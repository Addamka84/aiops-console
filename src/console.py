"""A konzol REST API-ja (FastAPI). Az OpenAPI-leiras: /docs.

Szerepkorok (Bearer token, kornyezeti valtozokbol; a tokenek nem kerulnek konfigtarba/repoba):
- read     (CONSOLE_READ_TOKEN):     olvasas, regex-teszt, JAVASLAT letrehozasa (nem modosit eles konfigot)
- operator (CONSOLE_OPERATOR_TOKEN): a read joga + napi uzemeltetes: incidens allapota / jegyzet / visszajelzes, visszajatszas,
                                     karbantartasi ablak (max. 168 ora), ujdonsag-leletek lezarasa, kezi napi osszefoglalo. Konfigot (zajlista,
                                     snooze, topologia, szabalyok, beallitasok) NEM ir, javaslatot NEM hagy jova, auditot nem olvas.
- admin    (CONSOLE_ADMIN_TOKEN):    minden, kozvetlen iras, javaslat jovahagyasa, feladatok inditasa, audit
Kulon, szerepkor nelkuli token: CONSOLE_METRICS_TOKEN csak a GET /metrics-et nyitja (a metrikagyujtonek; a read token is eleg hozza).
SSO (P2/8, sso.py, alapbol ki): token nelkuli keresnel a hitelesito proxy alairt JWT-je (SSO_HEADER); a szerepkor az SSO_ADMIN / SSO_OPERATOR /
SSO_READ listabol. SSO-val iro keres (nem GET/HEAD) csak 'X-Aiops-UI: 1' fejleccel (CSRF-vedelem: a proxy a JWT-t automatikusan kuldi).
Token es SSO nelkul a vedett vegpontok 503-at adnak.
"""
import collections
import datetime as dt
import difflib
import hmac
import json
import os
import re
import time
from collections.abc import Awaitable, Callable, Container, Iterable
from typing import Any, NoReturn

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

import aiops
import prefilter
import llm
import knownrules
import jobs
import vlogs
import core
import evidence
import ingest
import lifecycle
import maintenance
import metrics
import noisemodel
import notify
import novelty
import rules
import rulesync
import runtime
import settings
import sso
import supervisor
import inctree
import topology
from redact import redact
from store import StoreError

ACTOR_RX = re.compile(r"[^A-Za-z0-9_.-]")
ROLES = ("read", "operator", "admin")   # novekvo jogosultsag: minden szerepkor a kisebbek jogait is birja
MAX_BODY = 262144          # a kerestest legfeljebb ennyi bajt (a legnagyobb dokumentum, a topologia, ennel joval kisebb)
AUTH_FAIL_LIMIT = 10       # hibas tokenes proba / perc / kliens-cim: efelett 429 (a helyes tokenes keres tovabbra is atmegy)
MAX_PENDING_PER_ACTOR = 100  # egy SZEREPKOR (read / admin) legfeljebb ennyi fuggo javaslatot hagyhat (a cimke szabadon valaszthato: audit M6)
UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")


class Actor:
    def __init__(self, role: str, label: str, via: str = "token") -> None:
        self.role = role
        self.via = via
        self.name = f"sso:{label}" if via == "sso" else f"{role}:{label}" if label else role


class ConfigPut(BaseModel):
    content: dict
    comment: str = Field("", max_length=1000)


class DismissIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)


class ProposalIn(BaseModel):
    key: str = Field(max_length=40)
    comment: str = Field(max_length=1000)
    content: dict | None = None
    patch: dict | None = None


class TestIn(BaseModel):
    hours: int = 24
    content: dict | None = None
    patch: dict | None = None


class ExplainIn(BaseModel):
    host: str = Field("", max_length=200)
    ident: str = Field("", max_length=200)
    message: str = Field(..., min_length=1, max_length=4000)
    source: str = Field("syslog", max_length=20)
    level: str | None = Field(None, max_length=20)
    hours: int = 24              # 0: csak a szabalyok, elo ablak nelkul
    content: dict | None = None  # a meg nem mentett known-szerkesztes (ha nincs: a mentett dokumentum)


class IncStateIn(BaseModel):
    state: str = Field(..., max_length=20)
    owner: str | None = Field(None, max_length=80)


class IncBulkStateIn(BaseModel):
    ids: list[str] = Field(..., min_length=1, max_length=500)
    state: str = Field(..., max_length=20)
    owner: str | None = Field(None, max_length=80)
    note: str = Field("", max_length=2000)


class IncNoteIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)


FB_CHOICES = {"root_cause": ("correct", "wrong", "unsure", "n/a"), "severity": ("right", "too_high", "too_low"),
              "grouping": ("right", "should_split", "should_merge", "n/a")}


class IncFeedbackIn(BaseModel):
    root_cause: str = Field(..., max_length=20)
    severity: str = Field(..., max_length=20)
    grouping: str = Field(..., max_length=20)
    comment: str = Field("", max_length=1000)


INC_ID_RX = re.compile(r"^incident-\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
RUN_ID_RX = re.compile(r"^(incident|digest)-\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
MODEL_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")
REPLAY_MAX_DAYS = int(os.environ.get("REPLAY_MAX_DAYS", "30"))   # a VictoriaLogs megorzesi ideje: regebbi ablak nyers sorai mar nincsenek meg


class ReplayIn(BaseModel):
    source: str = Field(..., max_length=40)          # a tarolt digest / incidens azonositoja (pl. incident-2026-11-25T10:30:57Z)
    model: str | None = Field(None, max_length=100)  # ures: a jelenlegi modell
    metrics: bool = True                             # False: gepmetrikak nelkul (A/B meres a metrika-kontextusra)


class MaintIn(BaseModel):
    targets: list[str] = Field(..., min_length=1, max_length=20)
    hours: float = Field(..., gt=0, le=168)
    start: str | None = Field(None, max_length=20)   # UTC "2026-11-25T18:00:00Z"; nincs: most
    include_dependents: bool = True
    note: str = Field("", max_length=300)
    id: str | None = Field(None, max_length=64)


class TopoTestIn(BaseModel):
    text: str = ""
    content: dict | None = None  # a meg nem mentett szerkesztes (ha nincs: a mentett topologia)


class IngestTestIn(BaseModel):
    source: str = Field("", max_length=60)
    value: str = Field("", max_length=100)
    content: dict | None = None  # a meg nem mentett szerkesztes (ha nincs: a mentett dokumentum)


class RulesPreviewIn(BaseModel):
    content: dict | None = None  # a meg nem mentett szerkesztes (ha nincs: a mentett dokumentum)


class SnoozeIn(BaseModel):
    regex: str
    hours: float
    note: str = ""


class DigestIn(BaseModel):
    hours: int | None = None


def pretty(doc: Any) -> list[str]:
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False).splitlines()


def unified(old: Any, new: Any) -> str:
    return "\n".join(difflib.unified_diff(pretty(old), pretty(new), "current", "proposed", lineterm="", n=2))


def next_digest() -> str:
    now = core.utcnow()
    hh, mm = (int(x) for x in core.CFG["DIGEST_UTC"].split(":"))
    t = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if t <= now:
        t += aiops.dt.timedelta(days=1)
    return core.iso(t)


def create_app(rt: runtime.Runtime, tokens: dict[str, str] | None = None, sso_verifier: sso.Verifier | None = None) -> FastAPI:
    if tokens is None:      # eles inditas: a tokenek es az SSO a kornyezetbol (a tesztek kozvetlenul adjak at)
        cfg = sso.load_config()
        sso_verifier = sso.Verifier(cfg) if cfg is not None else None
        if cfg is not None:
            core.log(f"console: SSO enabled (header {cfg.header}, issuer {cfg.issuer})", event="console.sso.enabled")
        tokens = {"read": os.environ.get("CONSOLE_READ_TOKEN", "").strip(), "operator": os.environ.get("CONSOLE_OPERATOR_TOKEN", "").strip(),
                  "admin": os.environ.get("CONSOLE_ADMIN_TOKEN", "").strip(), "metrics": os.environ.get("CONSOLE_METRICS_TOKEN", "").strip()}
    store = rt.store
    metrics.SCHEMA["version"] = store.schema_version
    noisemodel.ADVISOR.attach(store)
    app = FastAPI(title="aiops-console", version="1.0", description="Configuration and control API of the aiops service.")

    for name_, tok_ in tokens.items():
        if tok_ and len(tok_) < 32:
            core.log(f"console: the {name_} token is short ({len(tok_)} characters): use at least 32 random characters", key=("console_short_token", name_),
                      event="console.token.short", level="warning", role=name_)
    _set = [t for t in tokens.values() if t]
    if len(_set) != len(set(_set)):     # azonos tokennel a magasabb szerepkor nyer: a gyengebbnek szant token is admin/operator lenne
        core.log("console: two roles share one token: the higher role wins, give each role its own token", key="console_dup_token",
                  event="console.token.duplicate", level="warning")
    fails: collections.defaultdict = collections.defaultdict(collections.deque)   # kliens-cim -> a hibas probak ideje (monoton, mp)

    def failure(ip: str) -> bool:
        now = time.monotonic()
        q = fails[ip]
        while q and now - q[0] > 60:
            q.popleft()
        q.append(now)
        if len(fails) > 1000:   # a tar ne nohessen korlatlanul
            for k in [k for k, v in fails.items() if not v or now - v[-1] > 60]:
                fails.pop(k, None)
        return len(q) > AUTH_FAIL_LIMIT

    def authed(need: str) -> Callable[[Request, str | None, str | None], Actor]:
        def dep(request: Request, authorization: str | None = Header(None), x_actor: str | None = Header(None)) -> Actor:
            if not any(tokens.get(r) for r in ROLES) and sso_verifier is None:
                raise HTTPException(503, "no API tokens configured (set CONSOLE_READ_TOKEN / CONSOLE_OPERATOR_TOKEN / CONSOLE_ADMIN_TOKEN)")
            got = (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""
            if not got and sso_verifier is not None and request.headers.get(sso_verifier.cfg.header):
                return sso_actor(request, need)
            gb = got.encode("utf-8", "replace")      # a compare_digest nem-ASCII str-re TypeError-t dobna (500)
            role = None
            if got:
                for r in reversed(ROLES):            # admin, operator, read: azonos tokennel a magasabb nyer
                    if tokens.get(r) and hmac.compare_digest(gb, tokens[r].encode("utf-8", "replace")):
                        role = r
                        break
            if role is None:
                # nincs alvas (a szinkron fuggoseg a szalkészletben futna, igy a hibas probak kimerithetnek): kliensenkenti korlat
                if failure(request.client.host if request.client else "-"):
                    raise HTTPException(429, "too many failed attempts", headers={"Retry-After": "60"})
                raise HTTPException(401, "missing or invalid token", headers={"WWW-Authenticate": "Bearer"})
            if ROLES.index(role) < ROLES.index(need):
                raise HTTPException(403, f"{need} token required")
            return Actor(role, ACTOR_RX.sub("", x_actor or "")[:32])
        return dep

    def sso_actor(request: Request, need: str) -> Actor:
        """Token nelkuli keres a proxy JWT-jevel (P2/8). Hibas allitas -> 401 (a hibas probak korlatja itt is), nincs szerepkor -> 403."""
        assert sso_verifier is not None
        try:
            claims = sso_verifier.verify(request.headers.get(sso_verifier.cfg.header, "").strip())
        except sso.SSOError as e:
            core.log(f"console: SSO assertion rejected: {e}", key=("console_sso_rejected", str(e)), event="console.sso.rejected", reason=str(e))
            if failure(request.client.host if request.client else "-"):
                raise HTTPException(429, "too many failed attempts", headers={"Retry-After": "60"}) from None
            raise HTTPException(401, "invalid SSO assertion") from None
        email, groups = sso.identity(claims)
        role = sso.role_for(sso_verifier.cfg, email, groups)
        if role is None:
            core.log("console: SSO user without a role", key=("console_sso_norole", email), event="console.sso.no_role", actor=sso.actor_label(email))
            raise HTTPException(403, "signed in, but no console role is assigned to this user (SSO_ADMIN / SSO_OPERATOR / SSO_READ)")
        if request.method not in ("GET", "HEAD") and request.headers.get("x-aiops-ui") != "1":
            raise HTTPException(403, "X-Aiops-UI: 1 header required for SSO write requests (CSRF protection)")
        if ROLES.index(role) < ROLES.index(need):
            raise HTTPException(403, f"{need} role required")
        return Actor(role, sso.actor_label(email), via="sso")

    read, operator, admin = authed("read"), authed("operator"), authed("admin")

    def metrics_reader(request: Request, authorization: str | None = Header(None), x_actor: str | None = Header(None)) -> Actor:
        """A /metrics: a kulon metrika-token (csak ez a vegpont) VAGY barmely szerepkor tokenje (read vagy feljebb)."""
        mt = tokens.get("metrics")
        got = (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""
        if mt and got and hmac.compare_digest(got.encode("utf-8", "replace"), mt.encode("utf-8", "replace")):
            return Actor("metrics", "")
        return read(request, authorization, x_actor)

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        if request.method in ("POST", "PUT", "PATCH"):
            cl = request.headers.get("content-length")
            if cl is None and request.headers.get("transfer-encoding"):
                return Response('{"detail":"chunked bodies are not accepted"}', 411, media_type="application/json")
            try:
                too_big = cl is not None and int(cl) > MAX_BODY
            except ValueError:
                too_big = True
            if too_big:
                return Response('{"detail":"request body too large"}', 413, media_type="application/json")
        t0 = time.monotonic()
        resp = await call_next(request)
        # route = az utvonal-sablon (pl. /api/v1/config/{key}), nem a konkret ut: igy a cimke zart keszletu marad
        route = getattr(request.scope.get("route"), "path", None) or "unmatched"
        metrics.HTTP_REQUESTS.inc(route=route, method=request.method, status=f"{resp.status_code // 100}xx")
        metrics.HTTP_DURATION.observe(time.monotonic() - t0, route=route, method=request.method)
        if request.url.path.startswith("/api/") or request.url.path == "/last":
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def vl_down(e: BaseException) -> str:
        core.log(f"console: VictoriaLogs error: {type(e).__name__}: {e}", key="console_vl", event="console.vl.error", level="error", error=type(e).__name__)
        return "VictoriaLogs query failed (details in the service log)"

    def check_key(key: str) -> None:
        if key not in runtime.KEYS:
            raise HTTPException(404, f"unknown config key {key!r}; expected one of {', '.join(runtime.KEYS)}")

    def fail(e: Exception) -> NoReturn:
        if isinstance(e, runtime.DocError):
            raise HTTPException(422, {"errors": e.errors})
        raise HTTPException(409 if "stale" in str(e) or "already" in str(e) else 404, str(e))

    # ------------------------------------------------------------ nyitott (regi allapot-JSON kompatibilitas, health)
    @app.get("/api/v1/health", include_in_schema=False)
    def health():
        return {"ok": True, "version": aiops.__version__}

    # A UI statikus fajlok (nem tartalmaznak adatot; az adat az API-bol jon tokennel). Szigoru CSP: csak sajat forras.
    ui_types = {"app.js": "text/javascript; charset=utf-8", "app.css": "text/css; charset=utf-8", "index.html": "text/html; charset=utf-8"}
    ui_headers = {
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
                                   "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache",
    }

    def ui_file(name: str) -> Response:
        with open(os.path.join(UI_DIR, name), "rb") as f:
            return Response(f.read(), media_type=ui_types[name], headers=ui_headers)

    @app.get("/", include_in_schema=False)
    def root():
        return ui_file("index.html")

    @app.get("/ui/{name}", include_in_schema=False)
    def ui_static(name: str):
        if name not in ui_types or name == "index.html":
            raise HTTPException(404, "not found")
        return ui_file(name)

    def brief(r: object) -> dict[str, Any] | None:
        """A nyitott /last csak a metaadatot adja (nem a naplotartalmat, a hosztokat, a belso vegpontot): a reszletek a tokenes /api/v1/status-ban vannak."""
        if not isinstance(r, dict):
            return None
        out = {k: r[k] for k in ("kind", "window", "all_clear") if k in r}
        out["issues"] = len(r["issues"]) if isinstance(r.get("issues"), list) else 0
        return out

    @app.get("/last", include_in_schema=False)
    def last():
        return {"last_digest": brief(aiops.STATUS.get("last_digest")), "last_incident": brief(aiops.STATUS.get("last_incident"))}

    # Prometheus-formatum (P1/4). A gyujto (VictoriaMetrics) a kulon metrika-tokennel kerdezi le (az csak ide er), vagy read tokennel.
    @app.get("/metrics", include_in_schema=False)
    def metrics_text(_: Actor = Depends(metrics_reader)):
        return Response(metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8", headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/whoami")
    def whoami(who: Actor = Depends(read)):
        out = {"role": who.role, "actor": who.name, "auth": who.via}
        if who.via == "sso" and sso_verifier is not None and sso_verifier.cfg.logout_url:
            out["logout_url"] = sso_verifier.cfg.logout_url
        return out

    # ------------------------------------------------------------ allapot
    @app.get("/api/v1/status")
    def status(_: Actor = Depends(read)):
        s = dict(aiops.STATUS)
        s["maintenance_active"] = [{"id": w.get("id"), "targets": w.get("targets", []), "end": w.get("end"), "note": w.get("note", "")}
                                   for w in maintenance.active()]
        s["config"] = {"known_rev": store.revision_id("known"), "settings_rev": store.revision_id("settings"),
                       "topology_rev": store.revision_id("topology"), "rules_rev": store.revision_id("rules")}
        s["settings"] = settings.effective((store.current("settings") or {"content": {}})["content"])
        s["notify_channels"] = notify.channels()
        s["notify_configured"] = bool(s["notify_channels"])
        s["rules_sync"] = rulesync.status()
        s["db"] = {"schema_version": store.schema_version, "warning": store.schema_warning, "audit_copy_queue": len(aiops.AUDIT_OUT)}
        s["next_digest_utc"] = next_digest()
        return s

    # ------------------------------------------------------------ konfig
    @app.get("/api/v1/config/{key}")
    def get_config(key: str, raw: bool = False, _: Actor = Depends(read)):
        """raw=true: csak maga a dokumentum (szepen formazva), exportalashoz / diffhez."""
        check_key(key)
        cur = store.current(key)
        if raw:
            return Response(json.dumps((cur or {"content": {}})["content"], indent=2, ensure_ascii=False) + "\n", media_type="application/json")
        out = cur or {"id": 0, "key": key, "content": {}}
        if key == "settings":
            out = dict(out, effective=settings.effective(out["content"]), spec=settings.describe())
        if key == "ingest":
            out = dict(out, effective=ingest.effective(out["content"]), levels=list(ingest.LEVELS))
        return out

    @app.put("/api/v1/config/{key}")
    def put_config(key: str, body: ConfigPut, who: Actor = Depends(admin)):
        check_key(key)
        try:
            doc = runtime.validate_doc(key, body.content)
        except runtime.DocError as e:
            fail(e)
        cur = store.current(key)
        if cur and cur["content"] == doc:
            return {"changed": False, "rev": cur["id"]}
        rid = store.put(key, doc, who.name, body.comment)
        rt.changed()
        return {"changed": True, "rev": rid}

    @app.get("/api/v1/config/{key}/revisions")
    def revisions(key: str, limit: int = Query(50, ge=1, le=200), _: Actor = Depends(read)):
        check_key(key)
        return store.revisions(key, limit)

    @app.get("/api/v1/config/{key}/revisions/{rid}")
    def revision(key: str, rid: int, _: Actor = Depends(read)):
        check_key(key)
        try:
            return store.revision(key, rid)
        except StoreError as e:
            fail(e)

    @app.post("/api/v1/config/{key}/diff")
    def diff_config(key: str, body: ConfigPut, _: Actor = Depends(read)):
        """Mentes elotti elonezet: mi valtozna a jelenlegihez kepest (nem ir semmit, nem validal)."""
        check_key(key)
        cur = (store.current(key) or {"content": {}})["content"]
        return {"changed": cur != body.content, "diff": unified(cur, body.content)}

    @app.get("/api/v1/config/{key}/revisions/{rid}/diff")
    def revision_diff(key: str, rid: int, _: Actor = Depends(read)):
        """Mit valtoztatna a visszaallitas: a jelenlegi -> a kivalasztott verzio."""
        check_key(key)
        try:
            old = store.revision(key, rid)["content"]
        except StoreError as e:
            fail(e)
        cur = (store.current(key) or {"content": {}})["content"]
        return {"changed": cur != old, "diff": unified(cur, old)}

    @app.post("/api/v1/config/{key}/rollback/{rid}")
    def rollback(key: str, rid: int, who: Actor = Depends(admin)):
        check_key(key)
        try:
            new = store.rollback(key, rid, who.name)
        except StoreError as e:
            fail(e)
        rt.changed()
        return {"changed": True, "rev": new}

    # ------------------------------------------------------------ regex-teszt (szaraz futas az elo naplon)
    @app.post("/api/v1/test/known")
    def test_known(body: TestIn, _: Actor = Depends(read)):
        if not 1 <= body.hours <= 168:
            raise HTTPException(422, {"errors": ["hours must be between 1 and 168"]})
        cur = store.current("known")["content"]
        try:
            if body.content is not None and body.patch is not None:
                raise runtime.DocError(["give either content or patch, not both"])
            doc = body.content if body.content is not None else runtime.apply_known_patch(cur, body.patch) if body.patch is not None else cur
            runtime.validate_doc("known", doc)
        except runtime.DocError as e:
            fail(e)
        try:
            raw = rt.raw_rows(body.hours)
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        res = prefilter.analyze_known(knownrules.Known(data=doc), raw)
        base = prefilter.analyze_known(knownrules.Known(data=cur), raw)
        res["baseline"] = {"noise_patterns": base["noise_patterns"], "noise_lines": base["noise_lines"],
                           "known_patterns": base["known_patterns"], "kept_patterns": base["kept_patterns"]}
        return res

    @app.post("/api/v1/explain")
    def explain(body: ExplainIn, _: Actor = Depends(read)):
        """'Miert nem jelent meg?': egy naplosor utja a modell bemenetebe (szint -> zaj -> snooze -> ismert ugy -> mintakorlat).
        Csak olvas; hours > 0 eseten az elo ablak (a modellnek gyujtott sorok) alapjan a mintakorlatot is megnezi."""
        if not 0 <= body.hours <= 168:
            raise HTTPException(422, {"errors": ["hours must be between 0 and 168"]})
        doc = body.content if body.content is not None else store.current("known")["content"]
        try:
            runtime.validate_doc("known", doc)
        except runtime.DocError as e:
            fail(e)
        raw = None
        if body.hours:
            try:
                raw = rt.raw_rows(body.hours)
            except (OSError, ValueError) as e:
                raise HTTPException(502, vl_down(e))
        try:
            res = prefilter.explain_line(knownrules.Known(data=doc), body.host, body.ident, body.message, body.source, body.level,
                                     raw=raw, must_keep=doc.get("must_keep", []),
                                     lookup=(lambda s, h, i, m: prefilter.count_line(s, h, i, m, body.hours)) if body.hours else None)
        except ValueError as e:
            raise HTTPException(422, {"errors": [str(e)]})
        res["hours"] = body.hours
        return res

    @app.post("/api/v1/test/ingest")
    def test_ingest(body: IngestTestIn, _: Actor = Depends(read)):
        """Egy nyers sulyossag-ertek normalizalasa a (meg nem mentett) leképezéssel: -> {level, mapped, default}."""
        doc = body.content if body.content is not None else (store.current("ingest") or {"content": {}})["content"]
        try:
            runtime.validate_doc("ingest", doc)
        except runtime.DocError as e:
            fail(e)
        level, mapped = ingest.Config(doc).level(body.source, body.value if body.value.strip() else None)
        return {"level": level, "mapped": mapped}

    # ------------------------------------------------------------ topologia: proba es lefedettseg
    def topo_of(content: dict[str, Any] | None) -> topology.Topology:
        doc = content if content is not None else (store.current("topology") or {"content": {}})["content"]
        try:
            runtime.validate_doc("topology", doc)
        except runtime.DocError as e:
            fail(e)
        return topology.Topology(doc)

    @app.post("/api/v1/test/topology")
    def test_topology(body: TopoTestIn, _: Actor = Depends(read)):
        """Mit kapna a modell a topologiabol egy adott szovegre (riasztas / naplosor): a talalt eszkozok es a bemenet szakasza."""
        topo = topo_of(body.content)
        ids = topo.match([body.text], limit=8)
        section = topo.section(ids)
        return {"matched": ids, "section": section, "chars": sum(len(x) + 1 for x in section), "assets": len(topo.assets)}

    cov_cache: dict = {}

    @app.get("/api/v1/topology/coverage")
    def topology_coverage(hours: int = Query(168, ge=1, le=336), _: Actor = Depends(read)):
        """Mi latszik a naplokban, de nincs a topologiaban ('unknown'), es mi van a topologiaban, de nem latszik ('silent'). 2 percig gyorsitotarazva."""
        topo = topo_of(None)
        hit = cov_cache.get(hours)
        if hit and time.monotonic() - hit[0] < 120:
            seen = hit[1]
        else:
            try:
                seen = vlogs.log_sources(hours)
            except (OSError, ValueError) as e:
                raise HTTPException(502, vl_down(e))
            cov_cache[hours] = (time.monotonic(), seen)
        return dict(topology.coverage(topo, seen), hours=hours, assets=len(topo.assets), seen=len(seen))

    # ------------------------------------------------------------ vmalert-szabalyok: elonezet (fajlt nem ir, a vmalertet nem hivja)
    @app.get("/api/v1/rules/preview")
    def rules_preview_saved(_: Actor = Depends(read)):
        """A mentett 'rules' dokumentumbol renderelt vmalert szabaly-fajl (a kovetkezo lepesben ez kerul a kozos mappaba)."""
        cur = store.current("rules")
        return dict(rules.preview((cur or {"content": {}})["content"], cur["id"] if cur else None), rev=cur["id"] if cur else 0)

    @app.post("/api/v1/rules/preview")
    def rules_preview_draft(body: RulesPreviewIn, _: Actor = Depends(read)):
        """Egy meg nem mentett szerkesztes ellenorzese es renderelese (hibak 200-as valaszban, mint a szerkesztoben szokas)."""
        if body.content is None:
            return rules_preview_saved(_)
        return rules.preview(body.content)

    @app.get("/api/v1/rules/sync")
    def rules_sync_state(_: Actor = Depends(read)):
        """A kiadas allapota (utolso kiserlet, a kiadott revizio) + a vmalert elo nezete a sajat (aiops-console-*) csoportokrol."""
        out = rulesync.status()
        out["saved_rev"] = store.revision_id("rules")
        out["vmalert"] = None
        if rulesync.configured():
            try:
                out["vmalert"] = [{"group": g, "rule": r, **v} for g, rs in rulesync.vm_groups().items() for r, v in rs.items()]
            except (OSError, ValueError):
                out["vmalert_error"] = "vmalert unavailable"
        return out

    @app.post("/api/v1/rules/sync")
    def rules_sync_run(who: Actor = Depends(admin)):
        """A mentett revizio ujrakiadasa (fajl ujrairasa + reload + ellenorzes), pl. a RULES_SYNC bekapcsolasa utan vagy hiba javitasa utan."""
        if not rulesync.enabled():
            raise HTTPException(409, "rule sync is off or not configured (RULES_SYNC, VMALERT_URL, RULES_DIR)")
        store.audit(who.name, "rules-sync-run", "re-apply requested")
        rulesync.kick(store, force=True)
        return {"requested": True}

    @app.post("/api/v1/novelty/{fid}/rule-draft")
    def novelty_rule_draft(fid: int, who: Actor = Depends(read)):
        """'+ rule': determinisztikus, KIKAPCSOLT count szabaly-vazlat a leletbol (host + azonosito + a sablon allando szovege), 7 napos
        visszateszttel; javaslatkent kerul be, a jovahagyas es a bekapcsolas az admin dolga (a regi '+ detector' helyett, 2026-12-01)."""
        f = store.nov_finding(fid)
        if not f:
            raise HTTPException(404, f"no finding {fid}")
        if novelty.is_summary(f):
            raise HTTPException(422, {"errors": ["this is a summary finding (several patterns), not one pattern: draft a rule from a single finding"]})
        cur = (store.current("rules") or {"content": {}})["content"] or {}
        rls = list(cur.get("rules", []))
        try:
            r, query = supervisor.finding_rule_draft(f, rls)
        except ValueError as e:
            raise HTTPException(422, {"errors": [str(e)]})
        err, bt = supervisor.check_coverage_query(query)
        if err:
            raise HTTPException(422, {"errors": [err]})
        assert bt is not None    # check_coverage_query: hiba nelkul mindig van backtest
        try:
            doc = runtime.validate_doc("rules", dict(cur, rules=rls + [r]))
        except runtime.DocError as e:
            fail(e)
        if store.count_pending(who.role) >= MAX_PENDING_PER_ACTOR:
            raise HTTPException(429, f"too many pending proposals from the {who.role} role (limit {MAX_PENDING_PER_ACTOR})")
        comment = (f"+ rule from finding #{fid} ({f['host']} / {f['ident']}), disabled: {r['id']}. Filter: {query}. "
                   f"{bt['hours'] // 24}-day backtest: {bt['firings']} firing(s), {bt['total']} matching line(s).")
        pid = store.add_proposal("rules", doc, who.name, comment, store.revision_id("rules"))
        return {"id": pid, "query": query, "backtest": bt, "rule": r["id"]}

    # ------------------------------------------------------------ Auto AI Supervisor (csak olvaso attekintes, jelentes)
    @app.get("/api/v1/supervisor")
    def supervisor_status(_: Actor = Depends(read)):
        return supervisor.status(store)

    @app.get("/api/v1/supervisor/runs")
    def supervisor_runs(limit: int = Query(20, ge=1, le=200), _: Actor = Depends(read)):
        return store.sup_runs(limit)

    @app.post("/api/v1/supervisor/run")
    def supervisor_run(who: Actor = Depends(admin)):
        if not supervisor.request_run():
            raise HTTPException(409, "the supervisor is off (SUPERVISOR_MODE)")
        store.audit(who.name, "supervisor-run", "manual run requested")
        return {"requested": True}

    # ------------------------------------------------------------ javaslatok (a felhasznalo hagyja jova)
    @app.post("/api/v1/proposals")
    def add_proposal(body: ProposalIn, who: Actor = Depends(read)):
        check_key(body.key)
        if (body.content is None) == (body.patch is None):
            raise HTTPException(422, {"errors": ["give exactly one of content or patch"]})
        if store.count_pending(who.role) >= MAX_PENDING_PER_ACTOR:
            raise HTTPException(429, f"too many pending proposals from the {who.role} role (limit {MAX_PENDING_PER_ACTOR})")
        cur = (store.current(body.key) or {"content": {}})["content"]
        try:
            if body.content is not None:
                doc = body.content
            elif body.key == "known":
                doc = runtime.apply_known_patch(cur, body.patch)
            else:  # settings: reszleges felulirasok; null torli a kulcsot
                doc = dict(cur)
                for k, v in (body.patch or {}).items():
                    if v is None:
                        doc.pop(k, None)
                    else:
                        doc[k] = v
            doc = runtime.validate_doc(body.key, doc)
        except runtime.DocError as e:
            fail(e)
        if doc == cur:
            raise HTTPException(422, {"errors": ["the proposal does not change anything"]})
        pid = store.add_proposal(body.key, doc, who.name, body.comment, store.revision_id(body.key))
        return {"id": pid, "status": "pending", "diff": unified(cur, doc)}

    def prop_view(p: dict[str, Any], with_diff: bool = True) -> dict[str, Any]:
        out = {k: p[k] for k in ("id", "ts", "author", "key", "comment", "status", "decided_ts", "decided_by", "reverted_ts", "reverted_by", "base_rev")}
        out["stale"] = p["status"] == "pending" and store.revision_id(p["key"]) != p["base_rev"]
        proposed = p["content"]
        if out["stale"]:   # a konfig kozben valtozott: az osszefesult eredmeny (vagy a konfliktus) latszik, a jovahagyas ezt hajtja vegre
            mp = store.merge_preview(p)
            out["merge"] = "clean" if mp["merged"] is not None else "conflict"
            out["conflicts"] = mp["conflicts"]
            if mp["merged"] is not None:
                proposed = mp["merged"]
        if p["key"] == "known" and p["status"] == "pending":
            # Bizonyitek a zajszabaly-javaslathoz (determinisztikus): figyelem-jelzes mindig, hatasvizsgalat a reszletes nezetben.
            cur_doc = (store.current("known") or {"content": {}})["content"]
            new_rules = [r for r in proposed.get("noise", []) if r not in cur_doc.get("noise", [])]
            if new_rules:
                out["attention"] = evidence.attention(new_rules)
                if with_diff:
                    out["evidence"] = evidence.noise_evidence(new_rules, store.nov_pattern_rows(), store.nov_findings("open", limit=500),
                                                              cur_doc.get("noise", []), redact)
        if with_diff:
            out["diff"] = unified((store.current(p["key"]) or {"content": {}})["content"], proposed)
        return out

    @app.get("/api/v1/proposals")
    def list_proposals(status_: str | None = Query(None, alias="status", pattern="^(pending|approved|rejected|reverted)$"),
                       limit: int = Query(50, ge=1, le=200), before: int | None = Query(None, ge=1), _: Actor = Depends(read)):
        """Legujabb elol; lapozas: before=<az elozo oldal utolso azonositoja>."""
        return [prop_view(p, with_diff=False) for p in store.proposals(status_, limit, before)]

    @app.get("/api/v1/proposals/{pid}")
    def get_proposal(pid: int, _: Actor = Depends(read)):
        try:
            return prop_view(store.proposal(pid))
        except StoreError as e:
            fail(e)

    @app.post("/api/v1/proposals/{pid}/approve")
    def approve(pid: int, force: bool = False, enable: bool = False, who: Actor = Depends(admin)):
        """enable=true szabaly-javaslatnal: a jovahagyas altal UJONNAN felvett, letiltott elemeket egy kovetkezo revizioban be is
        kapcsolja (a vazlatok letiltva erkeznek; bekapcsolas nelkul zsakutca). Mas kulcsnal nincs hatasa."""
        before, key = None, None
        try:
            prop = store.proposal(pid)
            if enable and prop["key"] == "rules":
                key = prop["key"]
                before = {d.get("id") for d in ((store.current(key) or {"content": {}})["content"] or {}).get(key, [])}
            rid = store.decide(pid, True, who.name, force=force, validate=runtime.validate_doc)
        except (StoreError, runtime.DocError) as e:
            fail(e)
        out = {"status": "approved", "rev": rid}
        if before is not None:
            cur = store.current(key)
            doc = json.loads(json.dumps(cur["content"]))
            ids = []
            for d in doc.get(key, []):
                if d.get("id") not in before and d.get("enabled") is False:
                    d["enabled"] = True
                    ids.append(d["id"])
            if ids:
                try:
                    doc = runtime.validate_doc(key, doc)
                    out["enable_rev"] = store.put(key, doc, who.name, f"enabled with the approval of proposal #{pid}: {', '.join(ids)}")
                    out["enabled"] = ids
                except runtime.DocError as e:
                    out["enable_error"] = str(e)[:200]
        rt.changed()
        return out

    @app.post("/api/v1/proposals/{pid}/reject")
    def reject(pid: int, who: Actor = Depends(admin)):
        try:
            store.decide(pid, False, who.name)
        except StoreError as e:
            fail(e)
        return {"status": "rejected"}

    @app.post("/api/v1/proposals/{pid}/revert")
    def revert(pid: int, who: Actor = Depends(admin)):
        """Undo: egy elfogadott javaslat valtoztatasanak visszavonasa; a kesobbi valtoztatasok maradnak. rev: null = mar nem volt ervenyben."""
        try:
            rid = store.revert(pid, who.name, validate=runtime.validate_doc)
        except (StoreError, runtime.DocError) as e:
            fail(e)
        rt.changed()
        return {"status": "reverted", "rev": rid}

    # ------------------------------------------------------------ statisztika (VictoriaLogs-bol)
    vol_cache: dict = {}

    @app.get("/api/v1/stats/volume")
    def stats_volume(hours: int = 24, by: str = "pipeline", _: Actor = Depends(read)):
        """Uzenetszam-idosor (stackelt grafikonhoz): by=pipeline|host, hours=6|24|72|168. 60 mp-ig gyorsitotarazva."""
        key = (hours, by)
        hit = vol_cache.get(key)
        if hit and time.monotonic() - hit[0] < 60:
            return hit[1]
        try:
            res = vlogs.log_volume(hours, by)
        except ValueError as e:
            raise HTTPException(422, {"errors": [str(e)]})
        except OSError as e:
            raise HTTPException(502, vl_down(e))
        vol_cache[key] = (time.monotonic(), res)
        return res

    @app.get("/api/v1/stats/trends")
    def stats_trends(days: int = Query(30, ge=7, le=90), _: Actor = Depends(read)):
        """Uzemeltetesi trendek (2.1): MTTA/MTTR, zajarany es javaslat-elfogadas napi (<=30 nap) vagy heti bontasban.
        MTTA = az incidenstol az elso nyugtazasig/lezarasig, MTTR = a (jelenleg ervenyes) lezarasig; a tomeges valtas (bulk) nem szamit
        bele a mediánba (tobbnyire regi incidensek utolagos rendezese), kulon darabszamkent jelenik meg. Az incidens ideje az azonositojabol."""
        now = dt.datetime.now(dt.timezone.utc)
        step = 1 if days <= 30 else 7
        start = (now - dt.timedelta(days=days)).replace(hour=0, minute=0, second=0, microsecond=0)
        if step == 7:
            start -= dt.timedelta(days=start.weekday())          # hetfotol
        n = (now - start).days // step + 1
        def ts(x: str) -> dt.datetime:
            return dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
        def bucket(t: dt.datetime) -> int:
            return (t - start).days // step
        def med(v: list[float]) -> float | None:
            v = sorted(v)
            return round(v[len(v) // 2], 1) if v else None
        b: list[dict[str, Any]] = [{"start": (start + dt.timedelta(days=i * step)).date().isoformat(), "incidents": 0, "acked": 0, "resolved": 0,
                                    "bulk": 0, "_a": [], "_r": [], "proposals": 0, "approved": 0, "rejected": 0,
                                    "reverted": 0, "pending": 0} for i in range(n)]
        try:
            rows = vlogs.vl_query(f"_time:{days + 7}d pipeline:ai kind:incident | fields _time, id | limit 20000", timeout=20)
            runs = vlogs.vl_query(f"_time:{days}d pipeline:ai kind:digest | fields _time, stats | sort by (_time) | limit 1000", timeout=20)
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        since = "incident-" + start.strftime("%Y-%m-%dT%H:%M:%SZ")
        tim = store.inc_timings(since)
        tot: dict[str, Any] = {"incidents": 0, "acked": 0, "resolved": 0, "bulk": 0, "_a": [], "_r": []}
        for r in {str(r.get("id")): r for r in rows if r.get("id")}.values():
            try:
                t0 = ts(str(r["id"])[len("incident-"):])
            except ValueError:
                continue
            k = bucket(t0)
            if not 0 <= k < n:
                continue
            t = tim.get(str(r["id"]))
            for d in (b[k], tot):
                d["incidents"] += 1
                if not t:
                    continue
                if t["ack"]:
                    d["acked"] += 1
                    if not t["ack_bulk"]:
                        d["_a"].append(max(0.0, (ts(t["ack"]) - t0).total_seconds() / 60))
                if t["res"]:
                    d["resolved"] += 1
                    if t["res_bulk"]:
                        d["bulk"] += 1
                    else:
                        d["_r"].append(max(0.0, (ts(t["res"]) - t0).total_seconds() / 60))
        for d in b + [tot]:
            a, rr = d.pop("_a"), d.pop("_r")
            d.update(mtta_min=med(a), mttr_min=med(rr), mtta_n=len(a), mttr_n=len(rr))
        for p in store.proposals(limit=2000):
            k = bucket(ts(p["ts"]))
            if 0 <= k < n:
                b[k]["proposals"] += 1
                b[k][p["status"] if p["status"] in ("approved", "rejected", "reverted", "pending") else "pending"] += 1
        noise = []
        for r in runs:
            try:
                st = json.loads(r.get("stats") or "{}")
            except ValueError:
                continue
            if st.get("window_lines"):
                noise.append({"time": r.get("_time"), **{k: int(st.get(k) or 0) for k in
                              ("window_lines", "candidate_lines", "noise_lines", "known_lines", "snoozed_lines", "kept_lines")}})
        return {"days": days, "bucket": "day" if step == 1 else "week", "buckets": b, "totals": tot, "noise": noise}

    @app.get("/api/v1/stats/runs")
    def stats_runs(limit: int = Query(14, ge=1, le=100), kind: str = "digest", _: Actor = Depends(read)):
        """A legutobbi futasok (digest / incident) 'mit neztem at' statisztikaja a VictoriaLogs pipeline:ai esemenyeibol."""
        if kind not in ("digest", "incident", "all"):
            raise HTTPException(422, {"errors": ["kind must be digest, incident or all"]})
        kinds = "in(digest,incident)" if kind == "all" else kind
        try:
            rows = vlogs.vl_query(f"_time:90d pipeline:ai kind:{kinds} | sort by (_time desc) | limit {int(limit)}")
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        out = []
        for r in rows:
            try:
                st = json.loads(r.get("stats") or "{}")
            except ValueError:
                st = {}
            out.append({"time": r.get("_time"), "kind": r.get("kind"), "window": r.get("window"), "model": r.get("model"),
                        "issue_count": int(r.get("issue_count") or 0), "max_severity": r.get("max_severity"),
                        "all_clear": r.get("all_clear") == "true", "dropped_known": int(r.get("dropped_known") or 0),
                        "secs": float(r.get("secs") or 0), "prompt_tokens": r.get("prompt_tokens"), "stats": st})
        return out

    # ------------------------------------------------------------ incidensek: lista, reszletek, allapot, jegyzet, visszajelzes
    SEV_ORDER = {s: i for i, s in enumerate(core.SEVERITIES)}

    def inc_heads(hours: int, limit: int) -> list[dict[str, Any]]:
        return vlogs.vl_query(f"_time:{int(hours)}h pipeline:ai kind:incident | sort by (_time desc) | limit {int(limit)}", timeout=20)

    def inc_issues(hours: int, parents: Iterable[str] | None = None) -> dict[str, list[dict[str, Any]]]:
        flt = f" parent:in({','.join(json.dumps(p) for p in parents)})" if parents else ""
        rows = vlogs.vl_query(f"_time:{int(hours)}h pipeline:ai kind:issue{flt} | sort by (_time desc) | limit 3000", timeout=20)
        by: dict = {}
        for r in rows:
            by.setdefault(str(r.get("parent", "")), []).append({
                "title": r.get("title", ""), "severity": r.get("severity", ""), "status": r.get("status", ""),
                "hosts": [x.strip() for x in str(r.get("hosts", "")).split(",") if x.strip()],
                "evidence": r.get("evidence", ""), "likely_cause": r.get("likely_cause", ""), "suggested_action": r.get("suggested_action", ""),
                "cause_basis": r.get("cause_basis", ""), "cause_quote": r.get("cause_quote", ""),
                "focus": r.get("focus", ""), "rank": int(r["rank"]) if str(r.get("rank", "")).isdigit() else 999})
        for v in by.values():
            # 2.1: elol a riasztashoz kapcsolodo ugy (focus), azon belul sulyossag, aztan a modell sorrendje (rank). A 2.1 elotti ugynek nincs
            # focus/rank mezoje: ott a regi sorrend (sulyossag) marad.
            v.sort(key=lambda i: (i["focus"] == "other", -SEV_ORDER.get(i["severity"], -1), i["rank"]))
        return by

    def inc_view(hd: dict[str, Any], issues: list[dict[str, Any]], meta: dict[str, Any] | None,
                 recur: dict[str, Any] | None = None) -> dict[str, Any]:
        m = meta or {}
        rc = recur or {}
        top = issues[0] if issues else None
        if top is not None and top.get("focus") == "other":     # egyik ugy sem a riasztasrol szol: a cim a riasztas, nem egy mellekes ugy
            top = None
        return {"id": hd.get("id"), "time": hd.get("_time"), "alert": hd.get("alert", ""), "summary": str(hd.get("_msg", "")).removeprefix("[AI incident] "),
                "title": (top or {}).get("title") or str(hd.get("alert", "")).split("\n")[0][:120], "max_severity": hd.get("max_severity", ""),
                "issue_count": int(hd.get("issue_count") or 0), "correlated_alerts": int(hd.get("correlated_alerts") or 1),
                "root_hypothesis": hd.get("root_hypothesis", ""), "root_confidence": hd.get("root_confidence", ""),
                "hosts": sorted({x for i in issues for x in i.get("hosts", [])} | ({str(hd["root_hypothesis"])} if hd.get("root_hypothesis") else set())),
                "state": m.get("state", "open"), "owner": m.get("owner", ""), "state_ts": m.get("ts"), "feedback": m.get("feedback"),
                "occurrences": int(rc.get("count") or 1), "last_occurrence": rc.get("last"), "recurs_of": hd.get("recurs_of") or None}

    def inc_check(inc: str) -> None:
        if not INC_ID_RX.match(inc):
            raise HTTPException(404, "unknown incident id")

    def inc_head(inc: str) -> dict[str, Any]:
        inc_check(inc)
        try:
            rows = vlogs.vl_query(f"_time:400d pipeline:ai kind:incident id:={json.dumps(inc)} | limit 1", timeout=20)
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        if not rows:
            raise HTTPException(404, "unknown incident id")
        return rows[0]

    @app.get("/api/v1/incidents")
    def incidents(hours: int = Query(168, ge=1, le=2160), state: str = "all", limit: int = Query(100, ge=1, le=500), _: Actor = Depends(read)):
        """Az AI-incidensek (a VictoriaLogs pipeline:ai esemenyeibol) a konzolon tarolt allapottal es visszajelzessel."""
        if state not in ("all", "unresolved") + store.INC_STATES:
            raise HTTPException(422, {"errors": ["state must be all, unresolved, open, acknowledged or resolved"]})
        try:
            heads = inc_heads(hours, limit)
            issues = inc_issues(hours, [str(h.get("id", "")) for h in heads if h.get("id")]) if heads else {}
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        ids = [str(h.get("id", "")) for h in heads]
        meta = store.inc_meta(ids)
        recur = store.inc_recurrences(ids)
        out = [inc_view(h, issues.get(i, []), meta.get(i), recur.get(i)) for h, i in zip(heads, ids)]
        if state == "unresolved":
            out = [x for x in out if x["state"] != "resolved"]
        elif state != "all":
            out = [x for x in out if x["state"] == state]
        return out

    @app.get("/api/v1/incidents/quality")
    def incidents_quality(days: int = Query(30, ge=1, le=365), _: Actor = Depends(read)):
        """Mennyire volt jo a triazs az emberi visszajelzes szerint (a legutobbi visszajelzes incidensenkent)."""
        try:
            heads = inc_heads(days * 24, 2000)
            meta = store.inc_meta(str(h.get("id", "")) for h in heads)
            fb_of = {k: m["feedback"] for k, m in meta.items() if m.get("feedback")}
            issues = inc_issues(days * 24, list(fb_of)) if fb_of else {}
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        fbs = list(fb_of.values())
        by_basis: dict[str, list[dict[str, Any]]] = {b: [] for b in (*metrics.CAUSE_LABELS, "none")}
        for k, f in fb_of.items():      # a visszajelzes az egesz incidensre szol: az elso (cimado) ugy cimkejehez szamit; none = nincs ugy vagy cimke
            b = str((issues.get(k) or [{}])[0].get("cause_basis") or "none")
            by_basis[b if b in by_basis else "none"].append(f)

        def rate(key: str, good: str, skip: Container[str] = ("n/a", "unsure"), of: list[dict[str, Any]] | None = None) -> dict[str, Any]:
            vals = [f.get(key) for f in (fbs if of is None else of) if f.get(key) not in skip]
            return {"good": sum(1 for v in vals if v == good), "rated": len(vals),
                    "rate": round(sum(1 for v in vals if v == good) / len(vals), 3) if vals else None}
        sev = [f.get("severity") for f in fbs]
        return {"days": days, "incidents": len(heads), "with_feedback": len(fbs),
                "states": {s: sum(1 for h in heads if (meta.get(str(h.get("id", ""))) or {}).get("state", "open") == s) for s in store.INC_STATES},
                "root_cause": rate("root_cause", "correct"), "severity": rate("severity", "right"), "grouping": rate("grouping", "right"),
                "root_cause_by_basis": {b: rate("root_cause", "correct", of=v) for b, v in by_basis.items()},
                "severity_too_high": sev.count("too_high"), "severity_too_low": sev.count("too_low")}

    @app.get("/api/v1/incidents/{inc}")
    def incident(inc: str, _: Actor = Depends(read)):
        hd = inc_head(inc)
        try:
            issues = inc_issues(400 * 24, [inc]).get(inc, [])
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        v = inc_view(hd, issues, store.inc_meta([inc]).get(inc), store.inc_recurrences([inc]).get(inc))
        try:
            items = json.loads(hd.get("alert_items") or "[]")
        except ValueError:
            items = []
        try:
            stats = json.loads(hd.get("stats") or "{}")
        except ValueError:
            stats = {}
        try:
            side = json.loads(hd.get("side_issues") or "[]")
        except ValueError:
            side = []
        v.update(issues=issues, alert_items=items if isinstance(items, list) else [],
                 side_issues=[s for s in side if isinstance(s, dict)] if isinstance(side, list) else [], window=hd.get("window", ""), model=hd.get("model", ""),
                 endpoint=hd.get("endpoint", ""), secs=hd.get("secs"), guard_notes=[x for x in str(hd.get("guard_notes", "")).split(" | ") if x],
                 ungrounded_hosts=int(hd.get("ungrounded_hosts") or 0),
                 ungrounded_text=[x for x in str(hd.get("ungrounded_text", "")).split(", ") if x], dropped_known=int(hd.get("dropped_known") or 0), stats=stats,
                 events=store.inc_events(inc), host_metrics=host_metrics_of(hd), changes=changes_of(hd))
        return v

    @app.get("/api/v1/incidents/{inc}/tree")
    def incident_tree(inc: str, _: Actor = Depends(read)):
        """Incidens-eletut fa (2.1): a riasztasok, az ugyek es a gyoker-hipotezis eszkozei a MAI topologia szerint (inctree.py)."""
        hd = inc_head(inc)
        try:
            issues = inc_issues(400 * 24, [inc]).get(inc, [])
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        try:
            items = json.loads(hd.get("alert_items") or "[]")
        except ValueError:
            items = []
        alerts = [str(x) for x in items if isinstance(x, (str, int))] if isinstance(items, list) and items else [str(hd.get("alert", "")).split("\n")[0]]
        tree = inctree.build(topo_of(None), [a for a in alerts if a.strip()], issues, str(hd.get("root_hypothesis") or ""))
        return dict(tree, topology_rev=store.revision_id("topology"), time=hd.get("_time"))

    @app.post("/api/v1/incidents/bulk/state")
    def incident_state_bulk(body: IncBulkStateIn, who: Actor = Depends(operator)):
        """Tobb incidens allapota egy lepesben (pl. egy karbantartas vagy ujrainditas utan). Ismeretlen azonositonal semmi nem valtozik (422);
        incidensenkent idovonal- es audit-bejegyzes; az opcionalis jegyzet minden megvaltozott incidensre felkerul."""
        if body.state not in store.INC_STATES:
            raise HTTPException(422, {"errors": [f"state must be one of {', '.join(store.INC_STATES)}"]})
        ids = list(dict.fromkeys(body.ids))
        bad = [i for i in ids if not isinstance(i, str) or not INC_ID_RX.match(i)]
        if bad:
            raise HTTPException(422, {"errors": [f"invalid incident id: {str(bad[0])[:60]}"]})
        try:
            found: set[str] = set()
            for k in range(0, len(ids), 100):
                part = ids[k:k + 100]
                rows = vlogs.vl_query(f"_time:400d pipeline:ai kind:incident id:in({','.join(json.dumps(i) for i in part)}) | fields id | limit {len(part) * 5}",
                                      timeout=20)
                found |= {str(r.get("id", "")) for r in rows}
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        unknown = [i for i in ids if i not in found]
        if unknown:
            raise HTTPException(422, {"errors": [f"unknown incident id(s): {', '.join(unknown[:5])}" + (" ..." if len(unknown) > 5 else "")]})
        try:
            res = store.inc_set_state_bulk(ids, body.state, who.name, None if body.owner is None else body.owner.strip(),
                                           redact(body.note.strip()))
        except StoreError as e:
            raise HTTPException(422, {"errors": [str(e)]})
        return {"ok": True, "state": body.state, "changed": len(res["changed"]), "unchanged": len(res["unchanged"])}

    @app.post("/api/v1/incidents/{inc}/state")
    def incident_state(inc: str, body: IncStateIn, who: Actor = Depends(operator)):
        inc_head(inc)
        try:
            store.inc_set_state(inc, body.state, who.name, None if body.owner is None else body.owner.strip())
        except StoreError as e:
            raise HTTPException(422, {"errors": [str(e)]})
        return {"ok": True}

    @app.post("/api/v1/incidents/{inc}/notes")
    def incident_note(inc: str, body: IncNoteIn, who: Actor = Depends(operator)):
        inc_head(inc)
        store.inc_add_note(inc, redact(body.text.strip()), who.name)
        return {"ok": True}

    @app.post("/api/v1/incidents/{inc}/feedback")
    def incident_feedback(inc: str, body: IncFeedbackIn, who: Actor = Depends(operator)):
        errs = [f"{k} must be one of {', '.join(v)}" for k, v in FB_CHOICES.items() if getattr(body, k) not in v]
        if errs:
            raise HTTPException(422, {"errors": errs})
        inc_head(inc)
        store.inc_set_feedback(inc, {"root_cause": body.root_cause, "severity": body.severity, "grouping": body.grouping,
                                     "comment": redact(body.comment.strip())}, who.name)
        return {"ok": True}

    # ------------------------------------------------------------ visszajatszas: egy tarolt futas ujra, masik modellel / a mai konfiguracioval
    def run_head(rid: str) -> dict[str, Any]:
        if not RUN_ID_RX.match(rid):
            raise HTTPException(422, {"errors": ["source must be a digest or incident id like incident-2026-11-25T10:30:57Z"]})
        try:
            rows = vlogs.vl_query(f"_time:400d pipeline:ai kind:in(digest,incident) id:={json.dumps(rid)} | limit 1", timeout=20)
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        if not rows:
            raise HTTPException(404, "unknown digest or incident id")
        return rows[0]

    @app.get("/api/v1/runs/{rid}/llm-call")
    def llm_call(rid: str, response: Response, _: Actor = Depends(operator)):
        """Egy digest / incidens modellhivasa: a pontos system + user prompt es a nyers valasz (a vedelmek elott). Naplosorok vannak benne,
        ezert a read szerepkor nem latja; PROMPT_KEEP_DAYS napig marad meg."""
        if not RUN_ID_RX.match(rid):
            raise HTTPException(422, {"errors": ["the id must be a digest or incident id like incident-2026-11-25T10:30:57Z"]})
        c = store.llm_call(rid)
        if c is None:
            raise HTTPException(404, f"the model call of this run is not stored (older than {core.CFG['PROMPT_KEEP_DAYS']} days, made before this feature, or PROMPT_KEEP_DAYS is 0)")
        response.headers["Cache-Control"] = "no-store"
        return c

    def changes_of(hd: dict[str, Any]) -> list[dict[str, Any]]:
        """A tarolt incidensfej "Recent changes" listaja (changes.context): [{host, at, containers}]."""
        try:
            ch = json.loads(hd.get("changes") or "[]")
        except ValueError:
            return []
        return [c for c in ch if isinstance(c, dict) and c.get("host")] if isinstance(ch, list) else []

    def host_metrics_of(hd: dict[str, Any]) -> dict[str, Any] | None:
        """A tarolt incidensfej gepmetrika-pillanatkepe (vmetrics.context) vagy None."""
        try:
            hm = json.loads(hd.get("host_metrics") or "null")
        except ValueError:
            return None
        return hm if isinstance(hm, dict) and isinstance(hm.get("hosts"), dict) else None

    def run_view(hd: dict[str, Any]) -> dict[str, Any]:
        """Egy tarolt futas osszevetheto alakja (a visszajatszas eredmenyevel azonos mezok)."""
        try:
            issues = inc_issues(400 * 24, [hd["id"]]).get(hd["id"], [])
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        try:
            side = json.loads(hd.get("side_issues") or "[]")
        except ValueError:
            side = []
        return {"id": hd["id"], "kind": hd.get("kind"), "time": hd.get("_time"), "model": hd.get("model", ""), "window": hd.get("window", ""),
                "alert": hd.get("alert", ""), "summary": re.sub(r"^\[AI \w+\] ", "", str(hd.get("_msg", ""))), "issues": issues,
                "side_issues": side if isinstance(side, list) else [], "root_hypothesis": hd.get("root_hypothesis", ""),
                "guard_notes": [x for x in str(hd.get("guard_notes", "")).split(" | ") if x],
                "secs": hd.get("secs"), "prompt_tokens": hd.get("prompt_tokens"), "out_tokens": hd.get("out_tokens"),
                "host_metrics": host_metrics_of(hd)}

    def replay_worker(rid: int, job: dict[str, Any], model: str) -> None:
        try:
            cur = store.current("known")
            known = knownrules.Known(data=cur["content"]) if cur else knownrules.Known(data={})
            pool = llm.EndpointPool(core.CFG["OLLAMA_URLS"], model)
            res = jobs.run_job(job, known, pool, model=model, replay=True)
            res.pop("job", None)
            store.replay_finish(rid, result=res)
        except jobs.ReplayError as e:
            store.replay_finish(rid, error=str(e))
        except Exception as e:  # noqa: BLE001 - a hatterszal hibaja a futas hibajakent latszik, nem tunik el
            store.replay_finish(rid, error=f"{type(e).__name__}: {e}")

    @app.get("/api/v1/replays/sources")
    def replay_sources(days: int = Query(7, ge=1, le=30), _: Actor = Depends(read)):
        """A visszajatszhato futasok (digest + incidens) az utolso `days` napbol, legujabb elol."""
        days = min(days, REPLAY_MAX_DAYS)
        try:
            rows = vlogs.vl_query(f"_time:{days}d pipeline:ai kind:in(digest,incident) | sort by (_time desc) | limit 200", timeout=20)
        except (OSError, ValueError) as e:
            raise HTTPException(502, vl_down(e))
        return [{"id": r.get("id", ""), "kind": r.get("kind", ""), "time": r.get("_time", ""), "model": r.get("model", ""),
                 "max_severity": r.get("max_severity", ""), "issue_count": int(r.get("issue_count") or 0),
                 "title": prefilter.cut(str(r.get("alert") or re.sub(r"^\[AI \w+\] ", "", str(r.get("_msg", "")))), 140)}
                for r in rows if RUN_ID_RX.match(str(r.get("id", "")))]

    @app.get("/api/v1/replays")
    def replay_list(limit: int = Query(50, ge=1, le=200), _: Actor = Depends(read)):
        return {"running": store.replay_running(), "default_model": core.CFG["MODEL"], "max_days": REPLAY_MAX_DAYS, "replays": store.replay_list(limit)}

    @app.get("/api/v1/replays/{rid}")
    def replay_get(rid: int, _: Actor = Depends(read)):
        r = store.replay_get(rid)
        if r is None:
            raise HTTPException(404, "unknown replay id")
        r["original"] = run_view(run_head(r["source"]))
        return r

    @app.post("/api/v1/replays")
    def replay_start(body: ReplayIn, who: Actor = Depends(operator)):
        """Egy tarolt digest / incidens ujrafuttatasa ugyanarra az ablakra, a mai zajlistaval, topologiaval es vedelmekkel, kerésre masik
        modellel. Nem ir a tarba, nem ertesit; egyszerre egy fut (a modellgep terhelese miatt). Hatterben fut: a GET /replays/{id} mutatja."""
        model = (body.model or "").strip() or core.CFG["MODEL"]
        if not MODEL_RX.match(model):
            raise HTTPException(422, {"errors": ["model may contain letters, digits and . _ : / - only"]})
        hd = run_head(body.source)
        try:
            job, notes = jobs.job_from_head(hd)
        except jobs.ReplayError as e:
            raise HTTPException(422, {"errors": [str(e)]})
        if not body.metrics:
            job["metric_context"] = False
            notes.append("host metrics left out of this replay (comparison run)")
        t_from = dt.datetime.strptime(job["window_from"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        if core.utcnow() - t_from > dt.timedelta(days=REPLAY_MAX_DAYS):
            raise HTTPException(422, {"errors": [f"the window starts more than {REPLAY_MAX_DAYS} days ago: its log lines are no longer kept"]})
        rid = store.replay_add(who.name, body.source, job["kind"], model, notes)
        if rid is None:
            raise HTTPException(409, "a replay is already running; wait for it to finish")
        lifecycle.start(replay_worker, f"replay-{rid}", args=(rid, job, model))
        return {"id": rid, "notes": notes}

    # ------------------------------------------------------------ karbantartasi ablakok
    MAINT_KEEP_ENDED = dt.timedelta(days=7)

    def maint_doc() -> dict[str, Any]:
        return (store.current("maintenance") or {"content": {"windows": []}})["content"]

    def maint_save(doc: dict[str, Any], who: Actor, comment: str) -> None:
        now = core.utcnow().replace(tzinfo=None)
        doc = {"windows": [w for w in doc.get("windows", [])   # a 7 napnal regebben lezart ablakok kikerulnek
                           if (maintenance.parse_ts(w.get("end")) or now) > now - MAINT_KEEP_ENDED]}
        try:
            doc = runtime.validate_doc("maintenance", doc)
            store.put("maintenance", doc, who.name, comment)
        except runtime.DocError as e:
            fail(e)
        rt.changed()

    @app.get("/api/v1/maintenance")
    def maintenance_list(_: Actor = Depends(read)):
        """A karbantartasi ablakok allapottal (active / upcoming / ended) es a tenylegesen lefedett eszkozokkel."""
        doc = maint_doc()
        return {"rev": store.revision_id("maintenance"), "windows": maintenance.views(core.TOPOLOGY, doc),
                "suppressed": aiops.STATUS.get("maintenance_suppressed", 0)}

    @app.post("/api/v1/maintenance")
    def maintenance_add(body: MaintIn, who: Actor = Depends(operator)):
        """Uj ablak (alapbol most indul). Olvaso token: javaslat (POST /proposals, key 'maintenance', content)."""
        now = core.utcnow().replace(tzinfo=None)
        start = maintenance.parse_ts(body.start) if body.start else now.replace(microsecond=0)
        if start is None:
            raise HTTPException(422, {"errors": ["start must be a UTC time like 2026-11-25T18:00:00Z"]})
        doc = maint_doc()
        wid = body.id or f"mw-{start.strftime('%Y%m%d-%H%M%S')}"
        w: dict[str, Any] = {"id": wid, "targets": [t.strip() for t in body.targets], "start": maintenance.fmt_ts(start),
             "end": maintenance.fmt_ts(start + dt.timedelta(hours=body.hours)), "include_dependents": body.include_dependents}
        if body.note.strip():
            w["note"] = redact(body.note.strip())
        maint_save({"windows": doc.get("windows", []) + [w]}, who, f"maintenance window {wid}: {', '.join(w['targets'])} until {w['end']}")
        return {"ok": True, "id": wid, "window": maintenance.views(core.TOPOLOGY, {"windows": [w]})[0]}

    @app.post("/api/v1/maintenance/{wid}/end")
    def maintenance_end(wid: str, who: Actor = Depends(operator)):
        """Ablak lezarasa most (aktiv: az 'end' most; meg nem kezdodott: torles)."""
        doc = maint_doc()
        now = core.utcnow().replace(tzinfo=None, microsecond=0)
        out, found = [], False
        for w in doc.get("windows", []):
            if w.get("id") != wid:
                out.append(w)
                continue
            found = True
            s = maintenance.parse_ts(w.get("start"))
            if s and s <= now:                                # aktiv: most er veget (ha ugyanabban a masodpercben indult, a kezdet 1 mp-cel korabbra)
                end = min(now, maintenance.parse_ts(w["end"]) or now)
                out.append(dict(w, start=maintenance.fmt_ts(min(s, end - dt.timedelta(seconds=1))), end=maintenance.fmt_ts(end)))
        if not found:
            raise HTTPException(404, "unknown maintenance window")
        maint_save({"windows": out}, who, f"maintenance window {wid} ended")
        return {"ok": True}

    # ------------------------------------------------------------ snooze: ideiglenes nemitas lejarati idovel
    def snooze_views() -> list[dict[str, Any]]:
        now = core.utcnow().replace(tzinfo=None)
        out = []
        for s in (store.current("known") or {"content": {}})["content"].get("snoozes", []):
            until = knownrules.parse_until(s.get("until"))
            left = int((until - now).total_seconds()) if until else 0
            out.append({"id": s.get("id"), "regex": s.get("regex"), "until": s.get("until"), "note": s.get("note", ""),
                        "active": left > 0, "remaining_s": max(left, 0)})
        return out

    @app.get("/api/v1/snoozes")
    def list_snoozes(_: Actor = Depends(read)):
        """Az ideiglenes nemitasok (aktiv + lejart, utobbiakat a prune_expired_snoozes patch torli)."""
        return snooze_views()

    @app.post("/api/v1/snoozes")
    def add_snooze(body: SnoozeIn, who: Actor = Depends(admin)):
        """Egy regex ideiglenes nemitasa (hours: 1..2160). Olvaso token: javaslat (POST /proposals, add_snoozes)."""
        cur = (store.current("known") or {"content": {}})["content"]
        item = {"regex": body.regex, "hours": body.hours, "note": body.note}
        try:
            doc = runtime.validate_doc("known", runtime.apply_known_patch(cur, {"add_snoozes": [item]}))
        except runtime.DocError as e:
            fail(e)
        added = doc["snoozes"][-1]
        rid = store.put("known", doc, who.name, f"snooze {added['id']} until {added['until']}" + (f": {body.note}" if body.note else ""))
        rt.changed()
        return {"rev": rid, "snooze": added}

    @app.delete("/api/v1/snoozes/{sid}")
    def delete_snooze(sid: str, who: Actor = Depends(admin)):
        cur = (store.current("known") or {"content": {}})["content"]
        try:
            doc = runtime.validate_doc("known", runtime.apply_known_patch(cur, {"remove_snooze_ids": [sid]}))
        except runtime.DocError as e:
            raise HTTPException(404, {"errors": e.errors})
        rid = store.put("known", doc, who.name, f"remove snooze {sid}")
        rt.changed()
        return {"rev": rid}

    # ------------------------------------------------------------ ujdonsag-eszlelo (jelentes mod)
    @app.get("/api/v1/novelty")
    def novelty_list(status: str = Query("open", pattern="^(open|dismissed|all)$"), limit: int = Query(100, ge=1, le=500),
                     _: Actor = Depends(read)):
        """Uj mintak es gyakorisag-ugrasok a naplokban + a detektor allapota (alapvonal, utolso futas, hiba)."""
        rows = store.nov_findings(None if status == "all" else status, limit=limit)
        adv = noisemodel.ADVISOR
        adv.ensure()                      # a hatterben tanul; kesz modell nelkul a leletek pontszam nelkul jonnek
        known = rt.get_known()
        for f in rows:
            sc = adv.score(f, known)
            if sc is not None:
                f["noise_score"], f["likely_noise"] = sc
        return {"status": novelty.status(store), "findings": rows, "advisor": adv.info()}

    @app.post("/api/v1/novelty/dismiss")
    def novelty_dismiss_many(body: DismissIn, who: Actor = Depends(operator)):
        """Tomeges lezaras azonositok szerint (csoport / 'valoszinuleg zaj' gomb); csak a nyitott leleteket erinti."""
        return {"dismissed": store.nov_dismiss_ids(body.ids, who.name, f"{len(body.ids)} finding(s) (bulk)")}

    @app.post("/api/v1/novelty/dismiss-all")
    def novelty_dismiss_all(who: Actor = Depends(operator)):
        return {"dismissed": store.nov_dismiss(None, who.name)}

    @app.post("/api/v1/novelty/{fid}/dismiss")
    def novelty_dismiss(fid: int, who: Actor = Depends(operator)):
        n = store.nov_dismiss(fid, who.name)
        if not n:
            raise HTTPException(404, f"no open finding {fid}")
        return {"dismissed": n}

    # ------------------------------------------------------------ feladatok, audit
    @app.post("/api/v1/jobs/digest")
    def job_digest(body: DigestIn | None = None, who: Actor = Depends(operator)):
        hours = (body.hours if body else None) or core.CFG["DIGEST_HOURS"]
        if not 1 <= hours <= 168:
            raise HTTPException(422, {"errors": ["hours must be between 1 and 168"]})
        aiops.COMMANDS.put({"cmd": "digest", "hours": hours})
        aiops.WAKE.set()
        store.audit(who.name, "job.digest", f"{hours} h")
        return {"queued": True, "hours": hours}

    @app.post("/api/v1/jobs/notify-test")
    def job_notify_test(who: Actor = Depends(admin)):
        if not notify.channels():
            raise HTTPException(409, notify.NOT_CONFIGURED)
        aiops.COMMANDS.put({"cmd": "notify-test"})
        aiops.WAKE.set()
        store.audit(who.name, "job.notify-test", "")
        return {"queued": True}

    def _failed_job(jid: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{12}", jid) or not any(j.get("id") == jid for j in aiops.STATUS.get("failed") or []):
            raise HTTPException(404, "no such failed job")

    @app.post("/api/v1/jobs/failed/{jid}/retry")
    def job_failed_retry(jid: str, who: Actor = Depends(admin)):
        """Hibas munka vissza a sorba (P2/9): a hibaszamlalo es a TTL ujraindul. A hatterszal a kovetkezo korben hajtja vegre."""
        _failed_job(jid)
        aiops.COMMANDS.put({"cmd": "job-retry", "id": jid})
        aiops.WAKE.set()
        store.audit(who.name, "job.retry", jid)
        return {"queued": True, "id": jid}

    @app.delete("/api/v1/jobs/failed/{jid}")
    def job_failed_drop(jid: str, who: Actor = Depends(admin)):
        """Hibas munka torlese a listabol (P2/9)."""
        _failed_job(jid)
        aiops.COMMANDS.put({"cmd": "job-drop", "id": jid})
        aiops.WAKE.set()
        store.audit(who.name, "job.drop", jid)
        return {"queued": True, "id": jid}

    @app.get("/api/v1/audit")
    def audit(limit: int = Query(100, ge=1, le=1000), _: Actor = Depends(admin)):
        return store.audit_list(limit)

    @app.get("/api/v1/audit/verify")
    def audit_verify(days: int = Query(7, ge=1, le=30), _: Actor = Depends(admin)):
        """Az audit hash-lancanak ellenorzese (P1/6): a teljes helyi lanc, es hogy a VictoriaLogsba orankent irt horgonyok (a lanc vege
        az adott pillanatban) megvannak-e a helyi auditban. Egy hianyzo horgony = a lanc vegerol sorok tuntek el vagy at lettek irva."""
        out = {"local": store.audit_verify(), "anchors": {"checked": 0, "missing": [], "error": ""}}
        try:
            rows = vlogs.vl_query(f"_time:{int(days)}d pipeline:ai kind:audit_anchor | fields _time, audit_id, hash | sort by (_time desc) | limit 500")
            for r in rows:
                out["anchors"]["checked"] += 1
                try:
                    aid = int(r.get("audit_id") or 0)
                except ValueError:
                    aid = 0
                if aid >= out["local"]["first_id"] and not store.audit_has(aid, str(r.get("hash", ""))):
                    out["anchors"]["missing"].append({"time": r.get("_time", ""), "audit_id": aid})
        except (OSError, ValueError) as e:
            out["anchors"]["error"] = vl_down(e)
        out["anchors"]["missing"] = out["anchors"]["missing"][:20]
        out["ok"] = out["local"]["ok"] and not out["anchors"]["missing"] and not out["anchors"]["error"]
        return out

    return app
