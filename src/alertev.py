"""Riasztas-bizonyitek (P1/7, az aiops.py szetbontasa): a riasztas cimkei (alert_labels), a flapping-dontes, a riasztas mogotti
naplosorok (alert_evidence / item_evidence: JournaldCritical, szabaly, regi detektor), a szabaly kikeresese (rule_of, core.RULES)
es az atnezett-forgalom statisztikaja (review_stats). A tesztek itt cserelik: alertev.item_evidence, alertev.review_stats."""
import json
import re
import datetime as dt
import time
from typing import TYPE_CHECKING, Any

import core
import ingest
import vlogs
from core import CFG, iso, log
from prefilter import analyze_known, cut

if TYPE_CHECKING:
    from knownrules import Known


def review_stats(known: "Known", raw: Any, t_from: dt.datetime, t_to: dt.datetime) -> dict[str, Any]:
    """Mit nezett at ez a futas: naplosorok az ablakban (forrasonkent), a jelolt (hibajellegu) sorok, mennyit vitt el a zaj / snooze / ismert
    ugy, mennyi jutott a modellhez. Sosem dob kivetelt (a statisztika hianya nem rontja el a munkat)."""
    stats: dict[str, Any] = {"hours": round((t_to - t_from).total_seconds() / 3600, 1)}
    try:
        a = analyze_known(known, raw)
        stats.update({
            "candidate_lines": a["candidate_lines"], "patterns": a["rows"], "noise_lines": a["noise_lines"],
            "snoozed_lines": a["snoozed_lines"], "known_lines": a["known_lines"], "kept_patterns": a["kept_patterns"],
            "kept_lines": a["kept_lines"],
        })
    except Exception as e:  # noqa: BLE001
        log(f"review stats (filters) failed: {type(e).__name__}: {e}", key="stats", event="stats.failed", level="warning", error=type(e).__name__)
    try:
        tot = vlogs.window_totals(t_from, t_to)
        stats["window_lines"] = sum(tot.values())
        stats["by_source"] = tot
    except (OSError, ValueError) as e:
        log(f"review stats (all lines) failed: {e}", key="stats", event="stats.failed", level="warning", error=type(e).__name__)
    return stats


SAFE_LABEL = re.compile(r"^[A-Za-z0-9_.:@-]{1,80}$")


def alert_labels(alerts_json: str | bytes | None, alertname: str = "", limit: int = 4) -> list[dict[str, str]]:
    """Az Alertmanager-webhook 'alerts' mezojebol a riasztasonkenti cimkek (legfeljebb `limit`; csak a host / azonosito jellegu mezok)."""
    try:
        arr = json.loads(alerts_json) if alerts_json else []
    except (TypeError, ValueError):
        arr = []
    out = []
    for a in arr if isinstance(arr, list) else []:
        lab = a.get("labels") if isinstance(a, dict) else None
        if isinstance(lab, dict):
            out.append({k: str(lab[k])[:80] for k in ("alertname", "host", "SYSLOG_IDENTIFIER", "appname", "severity", "monitor", "root", "mountpoint", "device") if k in lab})
        if len(out) >= limit:
            break
    if not out and alertname:
        out.append({"alertname": alertname})
    return out


def alerts_log_only(alerts_json: str | bytes | None) -> bool:
    """True, ha az Alertmanager-csoport MINDEN riasztasa 'notify: none' cimkes (vmalert-szabaly): csak naplo, nincs incidens-triazs.
    Ures / ervenytelen / cimke nelkuli csoport: False (a biztonsagos oldal: a riasztas feldolgozodik)."""
    try:
        arr = json.loads(alerts_json) if alerts_json else []
    except (TypeError, ValueError):
        return False
    labs = [a["labels"] for a in arr if isinstance(a, dict) and isinstance(a.get("labels"), dict)] if isinstance(arr, list) else []
    return bool(labs) and len(labs) == len(arr) and all(str(lab.get("notify", "")).strip().lower() == "none" for lab in labs)


def note_firing(state: dict[str, Any], key: str) -> int:
    """Egy riasztas tuzelesenek rogzitese (FLAP_WINDOW_H oraig orizve). -> a tuzelesek szama az ablakban (ezzel egyutt)."""
    hist = state.setdefault("alert_history", {})
    horizon = time.time() - max(1, CFG["FLAP_WINDOW_H"]) * 3600
    lst = [t for t in hist.get(key, []) if t >= horizon]
    lst.append(time.time())
    hist[key] = lst[-100:]
    for k in [k for k, v in hist.items() if not v or v[-1] < horizon]:   # regi kulcsok torlese
        del hist[k]
    return len(hist[key])


def flap_decision(firings: int, labels: list[dict[str, Any]], since_last_incident_s: float) -> tuple[bool, str]:
    """Flapping-e a riasztas (FLAP_COUNT tuzeles FLAP_WINDOW_H oran belul)? -> (kihagyjuk-e, megjegyzes az incidens szovegehez).
    Kihagyas csak akkor, ha az utolso incidens ota nem telt el FLAP_COOLDOWN_MIN; a kritikus riasztast SOHA nem hagyjuk ki."""
    if not CFG["FLAP_COUNT"] or firings < CFG["FLAP_COUNT"]:
        return False, ""
    note = f" (flapping: this alert fired {firings} times in the last {CFG['FLAP_WINDOW_H']} h)"
    critical = any(ingest.level_of(lab.get("monitor"), lab.get("severity")) == "critical" for lab in labels)
    if not critical and since_last_incident_s < CFG["FLAP_COOLDOWN_MIN"] * 60:
        return True, note
    return False, note


def alert_evidence(job: dict[str, Any], known: "Known", t_from: dt.datetime, t_to: dt.datetime) -> dict[str, Any] | None:
    """Egy incidens-munka bizonyitéka: a csomag MINDEN elemenek bizonyitekabol egyben. Az incidens csak akkor marad ki, ha MINDEN elemnek
    van bizonyitéka es mind zaj / snooze / ismert ugy; egyebkent a megtartott sorok (elemenkent) kerulnek a bemenetbe.
    -> {"kept", "suppressed", "total"} vagy None."""
    items = job.get("items") or [job]
    results = [item_evidence(it, known, t_from, t_to) for it in items]
    if all(r is None for r in results):
        return None
    kept = [x for r in results if r for x in r["kept"]][:14]
    suppressed = sum(r["suppressed"] for r in results if r)
    total = sum(r["total"] for r in results if r)
    if all(r is not None and r["total"] > 0 and not r["kept"] and not r.get("incomplete") for r in results):
        return {"kept": [], "suppressed": suppressed, "total": total}   # minden elem zaj, a lista teljes, nincs elnyelt crit sor: az incidens kimarad
    if not kept:
        return None            # egyes elemeknek nincs (elerheto) bizonyitéka: nem allapithato meg, hogy zaj
    # A legsulyosabb journald-prioritas: csak akkor ismert, ha MINDEN elem bizonyitekanak van (detektor / ismeretlen -> nincs plafon).
    prios = [r.get("prio") if r else None for r in results]
    prio = min(p for p in prios if p is not None) if prios and all(p is not None for p in prios) else None
    return {"kept": kept, "suppressed": suppressed, "total": total, "prio": prio}


EVIDENCE_ROWS = 8      # a bizonyitek-lekerdezes sorkorlatja; ha eleri, a lista csonka lehet (a valodi sort zaj kiszorithatta)


def rule_of(lab: dict[str, Any] | None) -> dict[str, Any] | None:
    """A riasztas (cimkek) szabalya a 'rules' konfigbol, ha van es engedelyezett. -> szabaly vagy None."""
    r = core.RULES.get(str((lab or {}).get("alertname", "")))
    return r if r and r.get("enabled", True) else None


def rule_evidence_query(rule: dict[str, Any], lab: dict[str, Any]) -> tuple[str | None, dict[str, str] | None]:
    """A szabaly bizonyitek-szuroje es csoportja egy riasztasra: count -> a szabaly szuroje a group_by cimkekre szukitve; raw -> az 'evidence'
    mezo (ha van). silence / absent: nincs (az elhallgatasnak nincs sora). -> (szuro, {mezo: ertek}) vagy (None, None)"""
    if rule["kind"] == "count" and rule.get("query"):
        group = {k: str(lab[k]) for k in rule.get("group_by") or [] if k in lab and SAFE_LABEL.match(str(lab[k]))}
        return rule["query"], group
    if rule["kind"] == "raw" and rule.get("evidence"):
        return rule["evidence"], {}
    return None, None


def item_evidence(job: dict[str, Any], known: "Known", t_from: dt.datetime, t_to: dt.datetime) -> dict[str, Any] | None:
    """Egy riasztas-elem mogotti tenyleges naplosorok (JournaldCritical -> a host/azonosito >=err sorai; detektor -> a szuro sorai). A zajszabaly / snooze /
    ismert ugy ezekre is hat. -> {"kept": [sorok], "suppressed": N, "total": N} vagy None (nem tamogatott riasztas, vagy a lekerdezes
    nem sikerult: ilyenkor a regi viselkedes marad, az incidens nem akad el)."""
    det = job.get("detector")
    if det:  # regi detektoros munka (az alpha.49-ben torolt motor; visszajatszas): a csoportra szukitett, a szuronek megfelelo sorok
        if det.get("mode") == "absent" or not det.get("query"):
            return None
        import logsql
        kept, suppressed, total = [], 0, 0
        try:
            rows = logsql.evidence_rows(det["query"], det.get("group") or {}, t_from, t_to, EVIDENCE_ROWS)
            for x in rows:
                total += x["hits"]
                if known.classify_idx(f"{x['host']} | {x['ident']} | {x['msg']}")[0] == "keep":
                    kept.append(f"{x['host']} | {x['ident']} | {x['hits']}x | {cut(x['msg'], 200)}")
                else:
                    suppressed += x["hits"]
        except (OSError, ValueError) as e:
            log(f"detector evidence query failed: {e}", key="alert_evidence", event="evidence.query.failed", level="warning", error=type(e).__name__)
            return None
        return {"kept": kept, "suppressed": suppressed, "total": total, "incomplete": len(rows) >= EVIDENCE_ROWS}
    targets = [lab for lab in job.get("alert_labels", []) if lab.get("alertname") == "JournaldCritical"
               and SAFE_LABEL.match(lab.get("host", "")) and SAFE_LABEL.match(lab.get("SYSLOG_IDENTIFIER", ""))]
    if not targets:
        return rule_item_evidence(job, known, t_from, t_to)
    kept, suppressed, total = [], 0, 0
    prio = None            # a legkisebb (legsulyosabb) PRIORITY a megtartott soroknal; 3 = err, <=2 = crit/alert/emerg
    incomplete = False     # a lista csonka (limit), vagy egy elnyelt sor crit/alert/emerg: a "minden zaj" dontes nem biztos (audit M5)
    try:
        for lab in targets:
            q = (f'_time:[{iso(t_from)}, {iso(t_to)}] _HOSTNAME:"{lab["host"]}" SYSLOG_IDENTIFIER:"{lab["SYSLOG_IDENTIFIER"]}" '
                 f"PRIORITY:in(0,1,2,3) | collapse_nums | stats by (_msg) count() as hits, min(PRIORITY) as prio | sort by (hits desc) | limit {EVIDENCE_ROWS}")
            rows = vlogs.vl_query(q)
            incomplete = incomplete or len(rows) >= EVIDENCE_ROWS
            for x in rows:
                try:
                    n = int(x.get("hits", 0) or 0)
                except ValueError:
                    n = 0
                try:
                    p = int(str(x.get("prio")))      # None -> "None" -> ValueError
                except (TypeError, ValueError):
                    p = 0          # ismeretlen prioritas: a legsulyosabbnak vesszuk (nincs plafon)
                msg = str(x.get("_msg", ""))
                total += n
                if known.classify_idx(f"{lab['host']} | {lab['SYSLOG_IDENTIFIER']} | {msg}")[0] == "keep":
                    kept.append(f"{lab['host']} | {lab['SYSLOG_IDENTIFIER']} | {n}x | {cut(msg, 200)}")
                    prio = p if prio is None else min(prio, p)
                else:
                    suppressed += n
                    incomplete = incomplete or p <= 2
    except (OSError, ValueError) as e:
        log(f"alert evidence query failed: {e}", key="alert_evidence", event="evidence.query.failed", level="warning", error=type(e).__name__)
        return None
    return {"kept": kept, "suppressed": suppressed, "total": total, "prio": prio, "incomplete": incomplete}


def rule_item_evidence(job: dict[str, Any], known: "Known", t_from: dt.datetime, t_to: dt.datetime) -> dict[str, Any] | None:
    """Egy szabaly-riasztas mogotti sorok a 'rules' konfigbol (rule_evidence_query): a count szabaly szuroje / a raw szabaly evidence mezoje.
    -> mint az item_evidence, vagy None (nincs ilyen szabaly / bizonyitek-szuro, vagy a lekerdezes nem sikerult)."""
    import logsql
    qs: list = []
    for lab in job.get("alert_labels", []):
        r = rule_of(lab)
        q, group = rule_evidence_query(r, lab) if r else (None, None)
        if q and group is not None and (q, tuple(sorted(group.items()))) not in [(x, tuple(sorted(g.items()))) for x, g in qs]:
            qs.append((q, group))
    if not qs:
        return None
    kept, suppressed, total, incomplete = [], 0, 0, False
    try:
        for q, group in qs[:4]:
            rows = logsql.evidence_rows(q, group, t_from, t_to, limit=EVIDENCE_ROWS)
            incomplete = incomplete or len(rows) >= EVIDENCE_ROWS
            for x in rows:
                total += x["hits"]
                if known.classify_idx(f"{x['host']} | {x['ident']} | {x['msg']}")[0] == "keep":
                    kept.append(f"{x['host']} | {x['ident']} | {x['hits']}x | {cut(x['msg'], 200)}")
                else:
                    suppressed += x["hits"]
    except (OSError, ValueError) as e:
        log(f"rule evidence query failed: {e}", key="alert_evidence", event="evidence.query.failed", level="warning", error=type(e).__name__)
        return None
    return {"kept": kept, "suppressed": suppressed, "total": total, "incomplete": incomplete}
