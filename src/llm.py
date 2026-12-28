"""Modell-vegpontok (P1/7, az aiops.py szetbontasa): a vegpont-keszlet (EndpointPool: elerhetoseg, visszalepes, valasztas),
az Ollama- es OpenAI-kompatibilis hivas a kimeneti semaval (SCHEMA), a valasz ertelmezese (parse_output) es az API-kulcs
korlatozasa (llm_host_allowed). A tesztek a hivast itt cserelik (llm.ollama_chat, llm._chat)."""
import http.client
import json
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Iterable
from typing import Any

import metrics
from core import CFG, ENV_CFG, SEVERITIES, iso, log, utcnow


SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "all_clear": {"type": "boolean"},
        "issues": {
            "type": "array",
            "maxItems": 5,
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                    "status": {"type": "string", "enum": ["new", "ongoing", "resolved"]},
                    "known_issue": {"type": "boolean"},
                    "hosts": {"type": "array", "items": {"type": "string"}},
                    "evidence": {"type": "string"},
                    "likely_cause": {"type": "string"},
                    "cause_quote": {"type": "string"},
                    "suggested_action": {"type": "string"},
                },
                "required": ["id", "title", "severity", "status", "known_issue", "hosts", "evidence", "likely_cause", "cause_quote",
                             "suggested_action"],
            },
        },
    },
    "required": ["summary", "all_clear", "issues"],
}


class OllamaError(Exception):
    """A modellhivas hibaja: a vegpont valaszolt, de a valasz nem hasznalhato (4xx, levagott, ervenytelen)."""


class NoAnswer(OllamaError):
    """A vegpont nem adott valaszt a generalasra (idotullepes, megszakadt kapcsolat, HTTP 5xx): lehet, hogy beragadt."""


def _raise_status(status: int, raw: bytes) -> None:
    if status != 200:
        raise (NoAnswer if status >= 500 else OllamaError)(f"HTTP {status}: {raw[:200]!r}")


def _http(url: str, method: str, path: str, body: bytes | None = None, timeout: float = 5,
          headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    u = urllib.parse.urlparse(url)
    # Hibas vegpont-cim (gepnev nelkul, pl. "ollama-host" sema nelkul; vagy nem szam port): OSError, mint egy elerhetetlen
    # vegpontnal, hogy a hivok szokasos "nem elerheto" aga kezelje (kulonben AttributeError / ValueError a fo ciklusig jutna).
    try:
        port = u.port
    except ValueError as e:
        raise OSError(f"invalid endpoint URL (port): {e}") from None
    if not u.hostname:
        raise OSError("invalid endpoint URL: no host (expected http(s)://host:port)")
    conn: http.client.HTTPConnection
    if u.scheme == "https":
        conn = http.client.HTTPSConnection(u.hostname, port or 443, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(u.hostname, port or 80, timeout=timeout)
    try:
        h = {"Content-Type": "application/json"} if body is not None else {}
        h.update(headers or {})
        conn.request(method, path, body, h)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, raw
    finally:
        conn.close()


def _hostport(url: str | None) -> tuple[str, str]:
    p = urllib.parse.urlsplit(url or "")
    host = (p.hostname or "").lower()
    return host, f"{host}:{p.port}" if p.port else host


def llm_host_allowed(url: str | None) -> bool:
    """Az URL hosztja a kornyezeti valtozoban rogzitett vegpontok kozott van, vagy az ALLOWED_LLM_HOSTS listaban."""
    host, hp = _hostport(url)
    if not host:
        return False
    fixed = {x for u in list(ENV_CFG.get("OLLAMA_URLS") or []) + [ENV_CFG.get("SUPERVISOR_URL") or ""] for x in _hostport(u) if x}
    allow = set(CFG.get("ALLOWED_LLM_HOSTS") or [])
    return host in fixed or hp in fixed or host in allow or hp in allow


def _auth(url: str | None = None) -> dict[str, str]:
    """Bearer fejlec az LLM_API_KEY-jel, de CSAK engedelyezett hosztra (audit M7): egy jovahagyott URL-csere nem viheti el a kulcsot."""
    if not CFG["LLM_API_KEY"]:
        return {}
    if url is not None and not llm_host_allowed(url):
        log(f"API key withheld: host not allowed (ALLOWED_LLM_HOSTS): {_hostport(url)[1]}", key=("nokey", url), event="llm.key.withheld", level="warning")
        return {}
    return {"Authorization": "Bearer " + CFG["LLM_API_KEY"]}


DOWN_WARN_AFTER = 3     # ennyi egymas utani sikertelen ellenorzes/probalkozas utan warning a kieses (elotte info: a rovid kieses nem riaszt)


class EndpointPool:
    """Prioritasi sorrendu vegpontok; a nem elerhetoeket exponencialis visszalepessel kerulgeti.

    Ket fuggetlen allapot: az elerhetoseg (state: a modell-lista lekerdezheto-e) es a generalas (gen: '' | 'suspect' | 'stuck'). Egy beragadt
    modellszerver a listat tovabbra is kiszolgalja, ezert a 'gen' allapotot a lista SOHA nem oldja fel, csak egy generalas (check_gen, answered).
    suspect: egy munka nem kapott valaszt, a probageneralas meg hatravan. stuck: a proba sem kapott, vagy DOWN_WARN_AFTER munka egymas utan nem."""

    def __init__(self, urls: Iterable[str], model: str) -> None:
        self.model = model
        self._lock = threading.Lock()   # az allapotot a munka-szal (pick/mark_down) es az ellenorzo szal (check_all) is irja
        self.eps: list[dict[str, Any]] = [{"url": u, "down_until": 0.0, "fails": 0, "state": "unknown", "checked": "", "latency_ms": None, "why": "",
                                           "down_checks": 0, "gen": "", "gen_why": "", "gen_fails": 0, "gen_checks": 0, "gen_blocked": False,
                                           "gen_due": 0.0, "gen_until": 0.0} for u in urls]

    def _probe(self, ep: dict[str, Any]) -> tuple[bool, str]:
        """Rovid timeoutu elerhetoseg- es modell-ellenorzes. -> (ok, ok_text)"""
        openai = CFG["LLM_API"] == "openai"
        try:
            status, raw = _http(ep["url"], "GET", "/v1/models" if openai else "/api/tags", timeout=CFG["PROBE_TIMEOUT"],
                                headers=_auth(ep["url"]) if openai else None)
        except (OSError, http.client.HTTPException) as e:
            return False, f"nem elerheto ({type(e).__name__})"
        if status != 200:
            return False, f"HTTP {status}"
        try:
            doc = json.loads(raw)
            names = [m.get("id", "") for m in doc.get("data", [])] if openai else [m.get("name", "") for m in doc.get("models", [])]
        except (ValueError, AttributeError):
            return False, "ervenytelen valasz"
        m = self.model
        if not any(n == m or (":" not in m and n.split(":")[0] == m) for n in names):
            return False, f"a modell ({m}) nincs a vegponton"
        return True, "ok"

    @staticmethod
    def _gen_reset(ep: dict[str, Any]) -> None:
        ep.update(gen="", gen_why="", gen_fails=0, gen_checks=0, gen_blocked=False, gen_due=0.0, gen_until=0.0)

    @staticmethod
    def _backoff(n: int) -> float:
        return float(min(CFG["BACKOFF_MAX"], CFG["BACKOFF_MIN"] * 2 ** min(max(n, 1) - 1, 20)))

    def answered(self, ep: dict[str, Any]) -> None:
        """Egy munka valaszt kapott a modelltol: a vegpont general."""
        with self._lock:
            self._gen_reset(ep)

    def no_answer(self, ep: dict[str, Any], reason: Any) -> None:
        """Egy munka nem kapott valaszt: a vegpont a probageneralasig (check_gen, az ellenorzo szalon) nem kap ujabb munkat."""
        with self._lock:
            ep["gen_fails"] += 1
            ep["gen"] = "stuck" if ep["gen"] == "stuck" or ep["gen_fails"] >= DOWN_WARN_AFTER else "suspect"
            ep["gen_why"] = f"answers but does not generate ({reason})"[:200]
            ep["gen_blocked"], ep["gen_due"], ep["gen_checks"] = True, 0.0, 0
        log(f"LLM endpoint did not answer a job: {ep['url']} ({reason}); a short test generation follows", key=("epgen", ep["url"]),
            event="llm.endpoint.suspect", endpoint=ep["url"])

    def check_gen(self) -> None:
        """Rovid probageneralas a gyanus es a beragadt vegpontokon, ha esedekes. Egeszseges vegponton SOHA nem hivja a modellt.
        Sikertelen proba: stuck, a kovetkezo BACKOFF_MIN..BACKOFF_MAX mulva. Sikeres: ujra kap munkat; de ha mar DOWN_WARN_AFTER munka egymas
        utan nem kapott valaszt (a rovid proba atmegy, az elemzes nem), csak a visszalepes utan, es a jelzes egy sikeres munkaig megmarad."""
        for ep in list(self.eps):
            if not ep["gen_blocked"] or ep["gen_due"] > time.monotonic():
                continue
            ok, why = self._probe(ep)
            if not ok:                       # kozben elerhetetlen lett: ez nem beragadas; a visszateresekor a check_all teszi esedekesse a probat
                with self._lock:
                    ep["state"], ep["why"] = "down", why
                    ep["gen_due"] = time.monotonic() + max(15, CFG["ENDPOINT_CHECK_S"])
                continue
            try:
                _test_generation(ep["url"], self.model)
                err = ""
            except OllamaError as e:
                err = str(e)
            with self._lock:
                if err:
                    ep["gen_checks"] += 1
                    ep["gen"], ep["gen_why"] = "stuck", f"answers but does not generate ({err})"[:200]
                    ep["gen_due"] = time.monotonic() + self._backoff(ep["gen_checks"])
                elif ep["gen_fails"] >= DOWN_WARN_AFTER:
                    ep["gen_blocked"] = False
                    ep["gen_until"] = time.monotonic() + self._backoff(ep["gen_fails"] - DOWN_WARN_AFTER + 1)
                    ep["gen_why"] = f"does not finish an analysis ({ep['gen_fails']} in a row), a short test works"
                else:
                    ep.update(gen="", gen_why="", gen_checks=0, gen_blocked=False, gen_due=0.0, gen_until=0.0)
                stuck, reason = ep["gen"] == "stuck", err or "no analysis finishes, a short test works"
            if stuck:
                log(f"LLM endpoint stuck: {ep['url']} answers but does not generate ({reason})", key=("epgen", ep["url"]),
                    event="llm.endpoint.stuck", level="warning", endpoint=ep["url"])
            else:
                log(f"LLM endpoint generates again: {ep['url']}", key=("epgen", ep["url"]), event="llm.endpoint.up", endpoint=ep["url"])

    def mark_down(self, ep: dict[str, Any], reason: Any) -> None:
        """Elerhetetlen vegpont, vagy hasznalhatatlan (de megerkezett) valasz. A megerkezett valaszt a hivo az answered()-del is jelzi."""
        with self._lock:
            ep["fails"] += 1
            wait = min(CFG["BACKOFF_MAX"], CFG["BACKOFF_MIN"] * (2 ** (ep["fails"] - 1)))
            ep["down_until"] = time.monotonic() + wait
            ep["state"] = "down"
            ep["why"] = str(reason)[:200]
        log(f"LLM endpoint down: {ep['url']} ({reason}); next try in {int(wait)} s", key=("ep", ep["url"]), event="llm.endpoint.down",
                level="warning" if ep["fails"] >= DOWN_WARN_AFTER else "info", endpoint=ep["url"], retry_s=int(wait))

    def pick(self) -> dict[str, Any] | None:
        """Az elso elerheto vegpont, vagy None. A lent levoket nem probalja a visszalepesi ido lejarta elott."""
        now = time.monotonic()
        for ep in self.eps:
            if ep["gen_blocked"] or max(ep["down_until"], ep["gen_until"]) > now:
                continue
            ok, why = self._probe(ep)
            if ok:
                if ep["state"] != "up":
                    log(f"LLM endpoint up: {ep['url']}", key=("ep", ep["url"]), event="llm.endpoint.up", endpoint=ep["url"])
                with self._lock:
                    ep["fails"], ep["state"], ep["why"] = 0, "up", ""
                return ep
            self.mark_down(ep, why)
        return None

    def check_all(self) -> None:
        """Hatterszal-ellenorzes: MINDEN vegpontot megprobal (csak az elerhetoseg es a modell megleteenek lekerdezese, MODELLHIVAS NELKUL), es frissiti
        az allapotot, az ellenorzes idejet es a valaszidot. Egy elerheto vegpont azonnal visszakerul a hasznalatba (a visszalepes nullazodik); egy
        elerhetetlen a kovetkezo ellenorzesig nem kerul a munkak ele (igy a munkak nem veszitenek el egy-egy probat rajta)."""
        for ep in list(self.eps):
            t0 = time.monotonic()
            ok, why = self._probe(ep)
            ms = int((time.monotonic() - t0) * 1000)
            with self._lock:
                ep["checked"] = iso(utcnow())
                ep["latency_ms"] = ms if ok else None
                ep["why"] = "" if ok else why
                if ok:
                    if ep["gen"] and ep["state"] == "down":      # ujraindult gep / szolgaltatas: a probageneralas azonnal esedekes, tiszta lappal
                        ep.update(gen_fails=0, gen_checks=0, gen_blocked=True, gen_due=0.0, gen_until=0.0)
                    ep["state"], ep["fails"], ep["down_until"], ep["down_checks"] = "up", 0, 0.0, 0
                else:
                    if ep["state"] != "down":
                        ep["fails"] = max(ep["fails"], 1)
                    ep["state"] = "down"
                    ep["down_until"] = max(ep["down_until"], time.monotonic() + max(15, CFG["ENDPOINT_CHECK_S"]))
                    ep["down_checks"] = ep.get("down_checks", 0) + 1
                sustained = not ok and ep["down_checks"] >= DOWN_WARN_AFTER
            if ok:
                log(f"LLM endpoint up: {ep['url']}", key=("epcheck", ep["url"]), event="llm.endpoint.up", endpoint=ep["url"])
            else:
                # Rovid kieses (pl. egy-ket perces ujrainditas) info; tartos kieses (DOWN_WARN_AFTER egymas utani ellenorzes) warning. Az uzenet a
                # warningnal mas, hogy az azonos kulcsu ismetles-szures atengedje; utana a kieses vegeig nem ismetlodik.
                log(f"LLM endpoint down: {ep['url']} ({why})" + (f", down for {DOWN_WARN_AFTER}+ checks" if sustained else ""),
                    key=("epcheck", ep["url"]), event="llm.endpoint.down", level="warning" if sustained else "info", endpoint=ep["url"],
                    down_checks=ep["down_checks"])

    def status(self) -> list[dict[str, Any]]:
        """state: up | down (nem elerheto) | suspect | stuck (elerheto, de nem general) | unknown."""
        now = time.monotonic()
        with self._lock:
            out = []
            for e in self.eps:
                gen = e["gen"] if e["state"] != "down" else ""
                until = max(e["gen_due"], e["gen_until"]) if gen else e["down_until"]
                out.append({"url": e["url"], "state": gen or e["state"], "fails": e["fails"], "retry_in_s": max(0, int(until - now)),
                            "checked": e["checked"], "latency_ms": e["latency_ms"], "why": e["gen_why"] if gen else e["why"]})
            return out


def _test_generation(ep_url: str, model: str) -> None:
    """A leheto legkisebb generalas (GEN_CHECK_TIMEOUT mp-ig var). A NUM_CTX es a KEEP_ALIVE a munkake, hogy az Ollama ne toltse ujra a modellt.
    A valasz tartalma nem szamit. Hiba: OllamaError. A modellhivas-metrikakba nem szamit bele."""
    msgs = [{"role": "user", "content": "Say ok."}]
    if CFG["LLM_API"] == "openai":
        path, headers = "/v1/chat/completions", _auth(ep_url)
        body: dict[str, Any] = {"model": model, "temperature": 0, "max_tokens": 16, "messages": msgs}
    else:
        path, headers = "/api/chat", {}
        body = {"model": model, "stream": False, "think": False, "keep_alive": CFG["KEEP_ALIVE"], "messages": msgs,
                "options": {"temperature": 0, "num_ctx": CFG["NUM_CTX"], "num_predict": 1}}
    try:
        status, raw = _http(ep_url, "POST", path, json.dumps(body).encode("utf-8"), timeout=CFG["GEN_CHECK_TIMEOUT"], headers=headers)
    except (OSError, http.client.HTTPException) as e:
        raise NoAnswer(f"test generation: {type(e).__name__}: {e}")
    _raise_status(status, raw)


def ollama_chat(ep_url: str, system: str, user: str, model: str | None = None) -> Any:
    """A modell hivasa; az API-tipus (CFG LLM_API) szerint Ollama vagy OpenAI-kompatibilis. Mindkettonel Ollama-alaku valasz:
    {"message": {"content": ...}, "prompt_eval_count": n, "eval_count": n}. A model (visszajatszasnal) felulirja a CFG MODEL-t.
    Minden hivas merve: aiops_llm_requests_total / _request_duration_seconds / _tokens_total (cimke: a modell neve, URL nem)."""
    name = model or CFG["MODEL"]
    t0 = time.monotonic()
    try:
        resp = _chat(ep_url, system, user, model)
    except Exception:
        metrics.LLM_REQUESTS.inc(model=name, outcome="error")
        raise
    finally:
        metrics.LLM_DURATION.observe(time.monotonic() - t0, model=name)
    metrics.LLM_REQUESTS.inc(model=name, outcome="ok")
    for direction, field in (("prompt", "prompt_eval_count"), ("output", "eval_count")):
        v = resp.get(field) if isinstance(resp, dict) else None
        if isinstance(v, int) and v > 0:
            metrics.LLM_TOKENS.inc(v, model=name, direction=direction)
    return resp


def _chat(ep_url: str, system: str, user: str, model: str | None = None) -> Any:
    if CFG["LLM_API"] == "openai":
        return _openai_chat(ep_url, system, user, model)
    body = json.dumps({
        "model": model or CFG["MODEL"], "stream": False, "think": False, "format": SCHEMA, "keep_alive": CFG["KEEP_ALIVE"],
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "options": {"temperature": 0, "seed": 1, "num_ctx": CFG["NUM_CTX"], "num_predict": 1500},
    }).encode("utf-8")
    try:
        status, raw = _http(ep_url, "POST", "/api/chat", body, timeout=CFG["GEN_TIMEOUT"])
    except (OSError, http.client.HTTPException) as e:
        raise NoAnswer(f"hivas sikertelen ({type(e).__name__}: {e})")
    _raise_status(status, raw)
    try:
        resp = json.loads(raw)
    except ValueError:
        raise OllamaError("ervenytelen JSON a valaszban")
    if resp.get("done_reason") == "length":
        raise OllamaError("a valasz levagodott (num_predict)")
    return resp


_OPENAI_NO_SCHEMA: set[str] = set()   # azok a vegpontok, amelyek a json_schema response_format-ot elutasitottak (json_object-re esunk vissza)


def _openai_chat(ep_url: str, system: str, user: str, model: str | None = None) -> dict[str, Any]:
    base = {"model": model or CFG["MODEL"], "temperature": 0, "seed": 1, "max_tokens": 1500,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    schema_fmt = {"type": "json_schema", "json_schema": {"name": "aiops_output", "schema": SCHEMA, "strict": True}}
    attempts = [{"type": "json_object"}] if ep_url in _OPENAI_NO_SCHEMA else [schema_fmt, {"type": "json_object"}]
    for fmt in attempts:
        body = json.dumps(dict(base, response_format=fmt)).encode("utf-8")
        try:
            status, raw = _http(ep_url, "POST", "/v1/chat/completions", body, timeout=CFG["GEN_TIMEOUT"], headers=_auth(ep_url))
        except (OSError, http.client.HTTPException) as e:
            raise NoAnswer(f"hivas sikertelen ({type(e).__name__}: {e})")
        if status in (400, 422) and fmt is schema_fmt:
            _OPENAI_NO_SCHEMA.add(ep_url)   # a szerver nem tamogatja a sema szerinti kimenetet: json_object-tel ujra
            continue
        _raise_status(status, raw)
        try:
            resp = json.loads(raw)
            choice = resp["choices"][0]
            content = choice["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise OllamaError("ervenytelen valasz (choices[0].message.content hianyzik)")
        if choice.get("finish_reason") == "length":
            raise OllamaError("a valasz levagodott (max_tokens)")
        usage = resp.get("usage") or {}
        return {"message": {"content": content}, "prompt_eval_count": usage.get("prompt_tokens"), "eval_count": usage.get("completion_tokens")}
    raise OllamaError("a vegpont egyik response_format-ot sem fogadta el")


def parse_output(content: str | bytes) -> dict[str, Any]:
    o = json.loads(content)
    if not isinstance(o, dict) or "issues" not in o:
        raise ValueError("hianyzo mezok")
    issues = []
    for i in o.get("issues", []) or []:
        if not isinstance(i, dict):
            continue
        i["severity"] = i.get("severity") if i.get("severity") in SEVERITIES else "low"
        i.setdefault("title", "")
        i.setdefault("hosts", [])
        issues.append(i)
    o["issues"] = issues
    o["summary"] = str(o.get("summary", ""))
    o["all_clear"] = bool(o.get("all_clear", False))
    return o
