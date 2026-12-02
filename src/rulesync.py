"""A 'rules' konfig kiadasa a vmalert fele: fajl a kozos mappaba, reload, ellenorzes, hiba eseten az elozo fajl visszaallitasa.

Kikapcsolt alapbol (RULES_SYNC=off) es csak akkor mukodik, ha a VMALERT_URL es a RULES_DIR is be van allitva (kornyezeti valtozok, mint a VL_URL).
Menete egy kiadasnak (minden lepes hibaja megallitja a kiadast, a vmalert a regi szabalyokkal fut tovabb):
  1. rules.render: a dokumentum ervenytelen -> nincs kiadas
  2. szaraz futtatas: minden engedelyezett szabaly kifejezese lefut a VictoriaLogson (a vmalert a LogsQL-t betolteskor nem ellenorzi);
     a VictoriaLogs elutasitasa (HTTP 4xx) = a szabaly hibas -> nincs kiadas; ha a VictoriaLogs nem elerheto, szinten nincs kiadas
  3. a fajl atomi cserevel kerul a mappaba (ideiglenes fajl + os.replace; a '.tmp' veg miatt a vmalert glob-ja nem latja)
  4. POST /-/reload, majd ellenorzes: vmalert_config_last_reload_successful, es a /api/v1/rules-ban pontosan a vart csoportok es szabalyok vannak
  5. sikertelen ellenorzes -> az elozo fajl visszairasa (vagy torlese), ujra reload; az allapot 'error', a konfig-revizio valtozatlan marad
     (a konzol NEM forgat vissza konfig-revizit magatol: az allapot latszik, a javitas vagy a visszaallitas a felhasznalo dontese)
A vmalert futasideju hibai (egy szabaly kiertekelese kozben) a /api/v1/rules/sync elo nezeteben latszanak.
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from typing import Any

import aiops
import core
import vlogs
import lifecycle
import rules

_LOCK = threading.Lock()          # egyszerre egy kiadas
_STATE_LOCK = threading.Lock()
STATE: dict[str, Any] = {"state": "off", "message": "", "ts": "", "rev": 0, "applied_rev": 0, "rules": 0}
_kick_lock = threading.Lock()
_worker: dict[str, Any] = {"thread": None, "again": False, "force": False, "store": None}
FAIL_FAST_S = 6      # ennyi ido utan egy "sikertelen reload" jelzes veglegesnek szamit (a metrika a reload elott meg a regi lehet)
POLL_S = 2
_OK_RX = re.compile(r"^vmalert_config_last_reload_successful\s+(\S+)\s*$", re.M)


def configured() -> bool:
    return bool(core.CFG.get("VMALERT_URL") and core.CFG.get("RULES_DIR"))


def enabled() -> bool:
    return configured() and core.CFG.get("RULES_SYNC") == "on"


def _set(state: str, message: Any, **kw: Any) -> dict[str, Any]:
    with _STATE_LOCK:
        STATE.update(state=state, message=str(message)[:500], ts=core.iso(core.utcnow()), **kw)
        snap = dict(STATE)
    core.log(f"rules-sync: {state}: {message}", key="rules_sync", event=f"rules.sync.{state}", level="error" if state == "error" else "info")
    return snap


def status() -> dict[str, Any]:
    with _STATE_LOCK:
        out = dict(STATE)
    out.update(configured=configured(), sync=core.CFG.get("RULES_SYNC", "off"))
    return out


# ---------------------------------------------------------------- vmalert
def _vm(method: str, path: str, timeout: float = 10) -> tuple[int, str]:
    req = urllib.request.Request(core.CFG["VMALERT_URL"].rstrip("/") + path, data=b"" if method == "POST" else None, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", "replace")


def _reload() -> None:
    st, _ = _vm("POST", "/-/reload")
    if st >= 300:
        raise OSError(f"reload answered HTTP {st}")


def _reload_ok() -> bool | None:
    """True / False a vmalert_config_last_reload_successful metrikabol; None, ha a metrika nincs."""
    _, text = _vm("GET", "/metrics")
    m = _OK_RX.search(text)
    return None if not m else m.group(1) == "1"


def vm_groups() -> dict[str, dict[Any, dict[str, Any]]]:
    """{csoport: {szabaly: {"health", "error", "state"}}} a SAJAT (aiops-console-*) csoportokra, az elo vmalertbol."""
    _, body = _vm("GET", "/api/v1/rules")
    out: dict[str, dict[Any, dict[str, Any]]] = {}
    for g in (json.loads(body).get("data") or {}).get("groups") or []:
        if str(g.get("name", "")).startswith(rules.GROUP_PREFIX):
            out[g["name"]] = {r.get("name"): {"health": r.get("health", ""), "error": r.get("lastError", ""), "state": r.get("state", "")}
                              for r in g.get("rules") or []}
    return out


def verify(expected: Mapping[str, Iterable[Any]] | None, timeout_s: float) -> tuple[bool | None, str]:
    """A reload utan: a vmalert a vart csoportokat tartalmazza (expected = {csoport: [szabaly]}; None = csak a reload sikeressege szamit),
    a reload sikeres volt, es egy szabaly sem 'err' allapotu. -> (ok, uzenet); ok=None: leallitas szakitotta meg (nincs eredmeny)."""
    t0 = time.monotonic()
    last = "no answer from vmalert"
    while True:
        elapsed = time.monotonic() - t0
        try:
            ok = _reload_ok()
            if ok is False and elapsed >= FAIL_FAST_S:
                return False, "vmalert reported a failed configuration reload (vmalert_config_last_reload_successful=0)"
            if ok is not False:
                if expected is None:
                    if ok:
                        return True, "ok"
                else:
                    have = vm_groups()
                    if {g: set(r) for g, r in have.items()} == {g: set(a) for g, a in expected.items()}:
                        errs = [f"{rn}: {v['error']}" for g in have.values() for rn, v in g.items() if v["health"] == "err"]
                        if errs:
                            return False, "rule evaluation error: " + "; ".join(errs)[:300]
                        return True, "ok" if ok else "ok (reload metric not available)"
                    last = f"vmalert has the groups {sorted(have)}, expected {sorted(expected)}"
        except (OSError, ValueError) as e:
            last = f"vmalert not reachable ({type(e).__name__})"
        if elapsed >= timeout_s:
            return False, last
        if lifecycle.sleep(POLL_S):
            return None, "shutdown during verification"


# ---------------------------------------------------------------- fajl
def _write(path: str, text: str | None) -> None:
    """text=None: a fajl torlese. Atomi csere: a vmalert sosem lat fel-iras kozepi fajlt."""
    if text is None:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        return
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


DRY_MAX_SERIES = 200        # ennel tobb eredmenysor (= kulon riasztas egy kiertekeleskor) riasztas-aradat: nem adjuk ki
DRY_TIMEOUT_S = 20
DRY_MAX_BYTES = 2_000_000


def _dry_span_min(r: dict[str, Any]) -> Any:
    """A szaraz futtatas idoablaka percben: amit a vmalert egy kiertekeleskor nez (a raw-nal a csoport intervalluma, mert a vmalert ennyit ad)."""
    if r["kind"] == "silence":
        return r["history_h"] * 60
    if r["kind"] in ("count", "absent"):
        return r["window_min"]
    return max(1, r["interval_min"])


def dry_run(doc: dict[str, Any]) -> str | None:
    """Minden engedelyezett szabaly kifejezese lefut a VictoriaLogson, a vmalert-kiertekeles idoablakara korlatozva (start/end), sorkorlattal es
    valaszmeret-korlattal (audit M3). Elutasitas: a VictoriaLogs hibat ad, tul sok eredmenysor jon, a valasz tul nagy, VAGY idotullepes
    (korabban az idotullepes atment: egy percenkent futo, 20 mp-nel lassabb szabaly a vmalertet es a VictoriaLogs-ot is terhelne). -> hibauzenet vagy None."""
    now = core.utcnow()
    for r in (rules.full(x) for x in doc.get("rules", [])):
        if not r["enabled"]:
            continue
        q = f"{rules.expr(r)} | limit {DRY_MAX_SERIES + 1}"
        try:
            rows = vlogs.vl_query(q, timeout=DRY_TIMEOUT_S, start=now - aiops.dt.timedelta(minutes=_dry_span_min(r)), end=now, max_bytes=DRY_MAX_BYTES)
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", "replace").strip()
            except OSError:
                body = ""
            return f"rule {r['id']}: VictoriaLogs rejected the expression (HTTP {e.code}) {body[:200]}"
        except TimeoutError:
            return f"rule {r['id']}: the dry run took over {DRY_TIMEOUT_S} s (too expensive to run every {r['interval_min']} min)"
        except ValueError as e:
            return f"rule {r['id']}: {e}"
        except OSError as e:
            return f"VictoriaLogs not reachable ({type(e).__name__}): the rules were not checked and not applied"
        if len(rows) > DRY_MAX_SERIES:
            return f"rule {r['id']}: more than {DRY_MAX_SERIES} result rows in one evaluation (each row is a separate alert: alert flood)"
    return None


# ---------------------------------------------------------------- kiadas
def apply(doc: dict[str, Any], rev: Any, force: bool = False) -> dict[str, Any]:
    """Egy dokumentum kiadasa. -> az allapot (STATE masolata)."""
    with _LOCK:
        if not enabled():
            why = "RULES_SYNC is off" if configured() else "VMALERT_URL / RULES_DIR are not configured"
            return _set("off", f"{why}: revision {rev} is saved but not applied", rev=rev)
        _set("running", f"applying revision {rev}", rev=rev)
        try:
            out = rules.render(doc, rev)
        except ValueError as e:
            return _set("error", f"revision {rev} is invalid: {e}", rev=rev)
        text = out["files"][rules.FILE_NAME] if out["rules"] else None
        path = os.path.join(core.CFG["RULES_DIR"], rules.FILE_NAME)
        try:
            old = _read(path)
        except OSError as e:
            return _set("error", f"cannot read {path}: {e}", rev=rev)
        if text == old and not force:
            return _set("ok", "already in sync", rev=rev, applied_rev=rev, rules=out["rules"])
        err = dry_run(doc)
        if err:
            return _set("error", f"revision {rev} not applied: {err}", rev=rev)
        timeout_s = max(5, int(core.CFG.get("RULES_SYNC_TIMEOUT_S", 40)))
        try:
            _write(path, text)
        except OSError as e:
            return _set("error", f"revision {rev} not applied: cannot write {path}: {e}", rev=rev)
        try:
            _reload()
            ok, why = verify(rules.live_groups(doc), timeout_s)
        except (OSError, ValueError) as e:
            ok, why = False, f"vmalert reload failed ({type(e).__name__}: {e})"
        if ok:
            return _set("ok", f"revision {rev} applied ({out['rules']} rule(s))", rev=rev, applied_rev=rev, rules=out["rules"])
        if ok is None:   # leallitas: nem allitjuk vissza a regi fajlt (a kiadas lehet, hogy sikerult), csak jelezzuk
            return _set("error", f"revision {rev}: file written and vmalert reloaded, {why}; not verified", rev=rev)
        restored = ""
        try:
            _write(path, old)
            _reload()
            r_ok, r_why = verify(None, timeout_s)
            restored = " The previous file was restored and vmalert reloaded." if r_ok else f" The previous file was restored but verification failed: {r_why}"
        except (OSError, ValueError) as e:
            restored = f" Restoring the previous file failed: {e}"
        return _set("error", f"revision {rev} not applied: {why}.{restored}", rev=rev)


def kick(store: Any, force: bool = False) -> None:
    """Hatterszalban kiadja a mentett 'rules' dokumentum aktualis revizijat (egyszerre egy szal; kozben erkezo ujabb kerest is kiszolgal)."""
    with _kick_lock:
        _worker["again"] = True
        _worker["force"] = _worker["force"] or force
        _worker["store"] = store      # a mar futo szal is ezt hasznalja (2026-11-27: a regi tarba irt auditot, a teszt CI-ben idonkent elbukott)
        t = _worker["thread"]
        if t is not None and t.is_alive():
            return
        if lifecycle.stopping():
            return
        _worker["thread"] = lifecycle.start(_run, "rules-sync", args=(store,))


def _run(store: Any) -> None:
    while True:
        with _kick_lock:
            if not _worker["again"] or lifecycle.stopping():
                _worker["thread"] = None
                return
            _worker["again"], force, _worker["force"] = False, _worker["force"], False
            store = _worker.get("store") or store
        cur = store.current("rules")
        doc, rev = (cur["content"], cur["id"]) if cur else ({}, 0)
        try:
            st = apply(doc, rev, force)
        except Exception as e:  # noqa: BLE001 - a szal nem halhat meg csendben
            st = _set("error", f"unexpected: {type(e).__name__}: {e}", rev=rev)
        if st["state"] == "error" or (st["state"] == "ok" and not st["message"].startswith("already")):
            try:
                store.audit("system", "rules-sync", f"{st['state']}: {st['message']}"[:500])
            except Exception:  # noqa: BLE001
                pass
