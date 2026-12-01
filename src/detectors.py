"""Detektorok: a UI-rol szerkesztheto, naplo-alapu szabalyok, amelyeket az aiops maga ertekel ki (nem a vmalert).

Egy verziozott konfig-dokumentum ('detectors', mint a 'known'): {"detectors": [...]}. Egy detektor:
  id, name, enabled (alap: igaz), query (LogsQL SZURO, csovek nelkul), group_by [mezok] (csak mode=count),
  mode: count (>= threshold talalat az ablakban) | absent (az ablakban egyetlen talalat sincs: elhallgatas),
  threshold, window_min, cooldown_min (ugyanarra a csoportra ennyi ideig nem tuzel ujra),
  action: triage (incidens-elemzes a modellel, zaj/snooze/topologia, ertesites a szokasos szabaly szerint)
        | direct (kozvetlen HA-ertesites, modell nelkul) | none (csak az esemeny a tarban / a Status oldalon),
  severity (direct / none eseten a kuldott / rogzitett sulyossag), note.
Kiertekeles: DETECTOR_INTERVAL_S-enkent sajat szalon; a talalatok egy sorba kerulnek, a fo ciklus donti el a szuneteltetest (cooldown) es az
akciot. Visszateszt: ugyanaz a szuro a mult napjaira (nem atfedo ablakok), a hatas mentes elott latszik.
"""
import re

import aiops
import lifecycle
import logsql
from logsql import check_query, group_filter, parens_ok  # noqa: F401 - a regi hivok (tesztek, UI-vegpontok) ezen at erik el

MODES = ("count", "absent")
ACTIONS = ("triage", "direct", "none")
MAX_DETECTORS = 50
_ID_RX = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,48}$")
_FIELD_RX = logsql.FIELD_RX
_FIELDS = {"id", "name", "enabled", "query", "group_by", "mode", "threshold", "window_min", "cooldown_min", "action", "severity", "note"}
DEFAULTS = {"enabled": True, "group_by": [], "mode": "count", "threshold": 1, "window_min": 15, "cooldown_min": 60,
            "action": "triage", "severity": "medium", "note": ""}


def validate(doc):
    """-> hibak listaja (ures = ervenyes)."""
    if not isinstance(doc, dict):
        return ["the detectors document must be a JSON object"]
    errs = [f"unknown top-level key {k!r}" for k in doc if k != "detectors"]
    items = doc.get("detectors", [])
    if not isinstance(items, list):
        return errs + ["detectors must be a list"]
    if len(items) > MAX_DETECTORS:
        errs.append(f"at most {MAX_DETECTORS} detectors")
    seen = set()
    for i, d in enumerate(items):
        where = f"detectors[{i}]"
        if not isinstance(d, dict):
            errs.append(f"{where}: must be an object")
            continue
        did = d.get("id")
        if isinstance(did, str):
            where = f"detector {did!r}"
        extra = sorted(set(d) - _FIELDS)
        if extra:
            errs.append(f"{where}: unknown field(s) {', '.join(extra)}")
        if not isinstance(did, str) or not _ID_RX.match(did):
            errs.append(f"{where}: id must be lowercase letters, digits, '_', '.', '-' (max 49 chars)")
            continue
        if did in seen:
            errs.append(f"{where}: duplicate id")
        seen.add(did)
        name = d.get("name", did)
        if not isinstance(name, str) or not 1 <= len(name) <= 80:
            errs.append(f"{where}: name must be 1-80 characters")
        q = check_query(d.get("query"))
        if q:
            errs.append(f"{where}: {q}")
        mode = d.get("mode", "count")
        if mode not in MODES:
            errs.append(f"{where}: mode must be one of {', '.join(MODES)}")
        if d.get("action", "triage") not in ACTIONS:
            errs.append(f"{where}: action must be one of {', '.join(ACTIONS)}")
        if d.get("severity", "medium") not in aiops.SEVERITIES:
            errs.append(f"{where}: severity must be one of {', '.join(aiops.SEVERITIES)}")
        if not isinstance(d.get("enabled", True), bool):
            errs.append(f"{where}: enabled must be true or false")
        for f, lo, hi in (("threshold", 1, 1000000), ("window_min", 5, 1440), ("cooldown_min", 5, 10080)):
            v = d.get(f, DEFAULTS[f])
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                errs.append(f"{where}: {f} must be an integer between {lo} and {hi}")
        gb = d.get("group_by", [])
        if not isinstance(gb, list) or len(gb) > 3 or any(not isinstance(x, str) or not _FIELD_RX.match(x) for x in gb):
            errs.append(f"{where}: group_by must be a list of at most 3 field names")
        elif gb and mode == "absent":
            errs.append(f"{where}: group_by is not available for mode 'absent' (use one detector per source)")
        if not isinstance(d.get("note", ""), str) or len(d.get("note", "")) > 300:
            errs.append(f"{where}: note must be at most 300 characters")
    return errs


def full(d):
    """Hianyzo mezok alapertekkel."""
    out = dict(DEFAULTS)
    out.update(d)
    out.setdefault("name", out["id"])
    return out


_esc = logsql.esc


def _stats_query(d, window_filter):
    return logsql.stats_query(d["query"], d["group_by"], window_filter)


def evaluate(d, now=None):
    """Elo kiertekeles: -> [{"group": {...}, "hits": n}] a tuzelo csoportokra (absent: egy elem, group {}, hits 0).
    VictoriaLogs-hiba (OSError / ValueError) kivetelkent jon: a hivo kezeli."""
    d = full(d)
    q = _stats_query(d, f"_time:{d['window_min']}m")
    rows = aiops.vl_query(q, timeout=60)
    if d["mode"] == "absent":
        total = sum(int(r.get("hits", 0) or 0) for r in rows)
        return [{"group": {}, "hits": 0}] if total == 0 else []
    out = []
    for r in rows:
        try:
            n = int(r.get("hits", 0) or 0)
        except ValueError:
            continue
        if n >= d["threshold"]:
            out.append({"group": {k: str(r.get(k, "")) for k in d["group_by"]}, "hits": n})
    out.sort(key=lambda x: -x["hits"])
    return out[:20]


def evidence_rows(d, group, t_from, t_to, limit=8):
    """A tuzeles mogotti sorok (a csoportra szukitve): [{host, ident, msg, hits}]. Az 'absent' detektorra nincs (ures lista)."""
    d = full(d)
    if d["mode"] == "absent":
        return []
    return logsql.evidence_rows(d["query"], group, t_from, t_to, limit)


def run_once(now=None):
    """Az osszes engedelyezett detektor kiertekelese; a talalatok a fo ciklus soraba (aiops.DETECTOR_HITS) kerulnek.
    Egy detektor hibaja (pl. ervenytelen szuro) csak az o allapotaban latszik, a tobbit nem erinti."""
    now = now or aiops.utcnow()
    for d in list(aiops.DETECTORS):
        if not d.get("enabled", True):
            continue
        st = aiops.DETECTOR_STATUS.setdefault(d["id"], {})
        try:
            hits = evaluate(d, now)
            st.update(last_eval=aiops.iso(now), last_hits=len(hits), error="")
            for h in hits:
                try:
                    aiops.DETECTOR_HITS.put_nowait({"detector": d, "group": h["group"], "hits": h["hits"]})
                except Exception:  # noqa: BLE001 - tele a sor: a talalat a kovetkezo korben ujra jon
                    break
        except (OSError, ValueError) as e:
            st.update(last_eval=aiops.iso(now), error=f"{type(e).__name__}: {e}"[:200])
            aiops.log(f"detector {d['id']}: evaluation failed: {e}", key=f"det_{d['id']}", event="detector.eval.failed", level="error", detector=d["id"])


def run_loop():
    """A sajat szal ciklusa (a service_loop inditja). Leall: lifecycle.stop_all()."""
    while not lifecycle.stopping():
        try:
            if aiops.CFG["DETECTOR_MODE"] == "on":
                run_once()
        except Exception as e:  # noqa: BLE001
            aiops.log(f"detector loop error: {type(e).__name__}: {e}", key="det_loop", event="detector.loop.error", level="error", error=type(e).__name__)
        lifecycle.sleep(max(30, aiops.CFG["DETECTOR_INTERVAL_S"]))


def describe(d, group, hits):
    """A riasztas szovege (az incidens / ertesites bemenete)."""
    d = full(d)
    g = ", ".join(f"{k}={v}" for k, v in (group or {}).items())
    if d["mode"] == "absent":
        return f"[DETECTOR] {d['name']}: no matching log lines at all in the last {d['window_min']} min (silence)"
    return f"[DETECTOR] {d['name']}: {hits} matching lines in the last {d['window_min']} min (threshold {d['threshold']})" + (f" for {g}" if g else "")


def backtest(d, hours, now=None):
    """A detektor hatasa a mult `hours` orajara (logsql.backtest)."""
    d = full(d)
    return logsql.backtest({k: d[k] for k in ("query", "mode", "threshold", "window_min", "cooldown_min", "group_by")}, hours, now)


# ---------------------------------------------------------------- allapot-attekintes (ki tuzelt, melyik vazlat var bekapcsolasra)
NOISY_30D = 20                                            # ennyi tuzeles 30 napon belul: tul zajos (napi cooldown mellett is)
DRAFT_NOTES = ("supervisor draft", "from a new-pattern")  # a vazlatok megjegyzesenek eleje


def health(dets, fired=None, status=None):
    """dets: a konfiguralt detektorok; fired: {id: {"n": tuzeles 30 nap, "last": ido}}; status: aiops.DETECTOR_STATUS.
    -> [{id, name, enabled, fired_30d, last_fired, flags}]. Zászlók: draft-disabled (jovahagyott, de letiltott vazlat), disabled, noisy,
    quiet (engedelyezett, 30 napja nem tuzelt: nem hiba, csak tajekoztato), error (a kiertekeles hibaja)."""
    fired, status = fired or {}, status or {}
    out = []
    for d in dets:
        d = full(d)
        f = fired.get(d["id"], {})
        n = int(f.get("n", 0) or 0)
        flags = []
        if not d["enabled"]:
            flags.append("draft-disabled" if str(d.get("note", "")).startswith(DRAFT_NOTES) else "disabled")
        else:
            if n == 0:
                flags.append("quiet")
            if n >= NOISY_30D:
                flags.append("noisy")
        if (status.get(d["id"]) or {}).get("error"):
            flags.append("error")
        out.append({"id": d["id"], "name": d["name"], "enabled": d["enabled"], "mode": d["mode"], "severity": d["severity"], "action": d["action"],
                    "fired_30d": n, "last_fired": str(f.get("last", ""))[:19], "flags": flags})
    return out


def fired_30d():
    """{detector-id: {"n": tuzeles, "last": utolso}} a VictoriaLogs-bol (az aiops saját pipeline:ai kind:detector eseményei). OSError/ValueError a hívóra marad."""
    rows = aiops.vl_query("_time:30d pipeline:ai kind:detector | stats by (detector) count() as n, max(_time) as last", timeout=20)
    out = {}
    for r in rows:
        try:
            out[str(r.get("detector", ""))] = {"n": int(r.get("n", 0) or 0), "last": str(r.get("last", ""))}
        except ValueError:
            continue
    return out
