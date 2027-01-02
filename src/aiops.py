#!/usr/bin/env python3
"""aiops: napi osszefoglalo es incidens-triazs helyi LLM-mel.

VictoriaLogs (naplo) -> elo-szuro (known.json) -> Ollama (JSON-sema) -> uto-szuro -> VictoriaLogs (pipeline:ai).
Csak a Python standard konyvtarat hasznalja. Az LLM kimenete angol (a felhasznalo dontese).

Fontos tervezesi szempontok:
- Az Ollama-vegpont lehet, hogy ki van kapcsolva (gamer gep): rovid probe-timeout, vegpontonkent
  exponencialis visszalepes, a munkak varakozasi sorban maradnak, SOHA nincs szoros ciklus.
- Egyszerre egy LLM-hivas; hosszu (de vegesen) idozitett generalas; hiba eseten a vegpont "lent" allapotba kerul.
- A naplo szovege ADAT, nem utasitas; az LLM-nek nincs eszkoze, csak szoveget ad vissza.

A szolgaltatas (utemezo + varakozasi sor) es a konzol (API/UI) a main.py-bol indul. Ez a modul a hatterszolgaltatas:
allapot, utemezes, riasztas-sor es korrelacio, audit-masolat, eletjel, fo ciklus (service_loop), parancssor.
A tobbi resz kulon modulban (P1/7): core (konfig, naplo), vlogs (VictoriaLogs), knownrules (zajszabalyok), prefilter
(elofeldolgozas, modell-bemenet), llm (modell-vegpontok), alertev (riasztas-bizonyitek), guards (a kimenet orei),
notify (ertesites), jobs (munkafuttatas, visszajatszas).
Onallo hasznalat (fajl-alapu known.json, KNOWN_FILE):
  python3 aiops.py --once input  [--hours 24]            # csak a bemenet kiirasa
  python3 aiops.py --once digest [--hours 24] [--dry-run]  # egy osszefoglalo most
"""
import argparse
import datetime as dt
import io
import json
import os
import queue
import re
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

import core
import jobqueue
import jobs
import lifecycle
import metrics
import outage
import prefilter
import vlogs
from alertev import alert_labels, alerts_log_only, flap_decision, note_firing
from core import CFG, iso, log, utcnow
from knownrules import Known
from llm import EndpointPool
from notify import notify_test
from redact import redact


__version__ = "2.1.0-alpha.22"

# A konzol (API/UI) parancsai a hatterszalnak: {"cmd": "digest", "hours": N} | {"cmd": "notify-test"}
COMMANDS: queue.Queue = queue.Queue()
WAKE = threading.Event()  # a parancs azonnal felebreszti a ciklust
lifecycle.on_stop(WAKE)


# ---------------------------------------------------------------- "Miert nem jelent meg?" (egy naplosor utja az elofeldolgozason at)


# ---------------------------------------------------------------- Ollama vegpontok


# ---------------------------------------------------------------- munka futtatasa


# ---------------------------------------------------------------- allapot, utemezes

STATUS = core.STATUS
STATUS.update(version=__version__, started=iso(utcnow()))


State = dict[str, Any]     # a hatterszal allapota (STATE_FILE): pending, alert_items, recent_alert_keys, ...


def load_state() -> State:
    """A hatterszal allapota a STATE_FILE-bol. Hianyzo fajl: ures allapot. Olvashatatlan fajl: error-naplo, a fajl felreteve
    (STATE_FILE.bad-<ido>, vizsgalathoz), ures allapot (P2/9: a sor elvesztese nem lehet csendes)."""
    path = CFG["STATE_FILE"]
    s: Any = {}
    try:
        with open(path, encoding="utf-8") as f:
            s = json.load(f)
        if not isinstance(s, dict) or not isinstance(s.get("pending", []), list):
            raise ValueError("not a state object")
    except FileNotFoundError:
        s = {}
    except (OSError, ValueError) as e:
        bad = f"{path}.bad-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
        try:
            os.replace(path, bad)
        except OSError:
            bad = "(could not be moved aside)"
        log(f"the state file is unreadable, starting with an empty queue: {type(e).__name__}: {e}; the file was moved to {bad}",
            event="state.load.failed", level="error", error=type(e).__name__)
        s = {}
    s.setdefault("pending", [])
    s.setdefault("last_digest_date", "")
    s.setdefault("last_alert_ts", "")
    s.setdefault("recent_alert_keys", {})
    s["recent_alert_keys"] = {k: v for k, v in s["recent_alert_keys"].items() if not k.startswith("det:")}  # a torolt detektor-motor maradeka
    s.setdefault("incident_times", [])
    s.setdefault("alert_items", [])
    s.setdefault("alert_history", {})
    s.setdefault("outages", [])
    jobqueue.normalize(s)
    return s


def save_state(s: State) -> None:
    """Atomikus mentes: ideiglenes fajl, fsync, csere, a konyvtar fsync-je (aramszunet utan se maradjon ures vagy fel fajl)."""
    try:
        path = CFG["STATE_FILE"]
        tmp = path + ".tmp"
        d = os.path.dirname(path) or "."
        os.makedirs(d, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(s, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        try:
            fd = os.open(d, os.O_RDONLY)
        except OSError:
            fd = -1             # Windows: konyvtar nem nyithato meg igy (csak a fejlesztoi gepen)
        if fd >= 0:
            try:
                os.fsync(fd)
            except OSError:
                pass
            finally:
                os.close(fd)
    except OSError as e:
        log(f"saving the state failed: {e}", key="state_save", event="state.save.failed", level="error", error=type(e).__name__)


def schedule_digest(state: State, now: dt.datetime) -> None:
    hh, mm = (int(x) for x in CFG["DIGEST_UTC"].split(":"))
    today = now.strftime("%Y-%m-%d")
    due = now >= now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if due and state["last_digest_date"] != today:
        state["last_digest_date"] = today
        state["pending"].append({
            "kind": "digest", "id": jobqueue.new_id(), "created": time.time(), "attempts": 0,
            "window_from": iso(now - dt.timedelta(hours=CFG["DIGEST_HOURS"])), "window_to": iso(now),
        })
        log(f"daily digest scheduled ({today})", event="digest.scheduled", day=str(today))


def parse_vl_time(s: Any) -> dt.datetime:
    """VictoriaLogs _time (RFC3339, nanoszekundumos tort is lehet) -> datetime (UTC), mikroszekundum pontossaggal."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z?$", str(s))
    if not m:
        raise ValueError(f"ervenytelen idobelyeg: {s!r}")
    base = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return base.replace(microsecond=int((m.group(2) or "")[:6].ljust(6, "0")))


def iso_us(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def poll_incidents(state: State, now: dt.datetime, known: Any = None) -> None:
    """Uj 'firing' riasztasok keresese a tarban; incidens-munkak letrehozasa (korlatozva, deduplikalva).

    FONTOS (hiba volt): a '_time:>T' szuro T-nel nagyobb esemenyt ad vissza; ha T masodperc-pontossagu, az azonos masodpercbeli
    esemeny (tortresszel) minden lekerdezesnel ujra talalat, es 30 perc mulva ujra incidenst inditott. Ezert az utolso
    esemeny idejet mikroszekundum-pontossaggal taroljuk, es a lekerdezes az utan 1 mikroszekundummal indul."""
    if not state["last_alert_ts"]:
        state["last_alert_ts"] = iso_us(now)  # az elso inditaskor a regi riasztasokat nem dolgozzuk fel
        return
    last = parse_vl_time(state["last_alert_ts"])
    if "." not in state["last_alert_ts"]:
        last += dt.timedelta(seconds=1)  # regi (masodperc-pontossagu) allapot: az utolso esemenyt ne dolgozzuk fel ujra
    since = iso_us(last + dt.timedelta(microseconds=1))
    try:
        rows = vlogs.vl_query(f'_time:>{since} appname:=alert alert_status:firing | sort by (_time) | fields _time, alertname, alert_root, alert_count, alerts, _msg')
    except (OSError, ValueError) as e:
        log(f"VictoriaLogs query failed (alerts): {e}", key="vl_alerts", event="vl.query.failed", level="error", error=type(e).__name__)
        return
    for r in rows:
        try:
            t = parse_vl_time(r.get("_time", ""))
        except ValueError:
            continue
        if t > last:
            last = t
        state["last_alert_ts"] = iso_us(last)
        metrics.ALERTS_RECEIVED.inc()
        key = f"{r.get('alertname', '')}|{r.get('alert_root', '')}"
        if alerts_log_only(r.get("alerts", "")):             # 'notify: none' szabaly: a riasztas mar a tarban van (appname:alert), triazs nincs
            STATUS["log_only_alerts"] = STATUS.get("log_only_alerts", 0) + 1
            metrics.ALERTS_SUPPRESSED.inc(reason="log_only")
            log(f"alert only logged (notify: none): {key}", key=("log_only", key), event="alert.suppressed", reason="log_only", alert_key=key)
            continue
        ki = known.alert_issue(r.get("_msg", "")) if known is not None else None
        if ki is not None:                                    # ismert ugy (match_alert): nincs incidens, es a korrelacioba sem kerul be
            STATUS["known_issue_alerts"] = STATUS.get("known_issue_alerts", 0) + 1
            metrics.ALERTS_SUPPRESSED.inc(reason="known_issue")
            log(f"alert is a known issue ({ki['id']}): logged only, no incident: {key}", key=("known_alert", key), event="alert.suppressed",
                reason="known_issue", alert_key=key, known_issue=ki["id"])
            continue
        mw = in_maintenance(r.get("_msg", ""), alert_labels(r.get("alerts", ""), r.get("alertname", "")))
        if mw is not None:                                    # karbantartasi ablak: nincs incidens, nincs korrelacio
            STATUS["maintenance_suppressed"] = STATUS.get("maintenance_suppressed", 0) + 1
            metrics.ALERTS_SUPPRESSED.inc(reason="maintenance")
            log(f"alert in a maintenance window ({mw['id']}): logged only, no incident: {key}", key=("maint_alert", key), event="alert.suppressed",
                reason="maintenance", alert_key=key, window=mw["id"])
            continue
        pr = pipeline_quiet(r.get("_msg", ""), alert_labels(r.get("alerts", ""), r.get("alertname", "")), t)
        if pr is not None:                                    # a naplogyujto lanc sajat ujraletrehozasa utan a tovabbitasi tunet: nincs incidens
            STATUS["pipeline_restart_suppressed"] = STATUS.get("pipeline_restart_suppressed", 0) + 1
            metrics.ALERTS_SUPPRESSED.inc(reason="pipeline_restart")
            log(f"log-shipping alert right after the log pipeline was recreated ({pr['host']} {pr['at']}: {', '.join(pr['containers'])}): "
                f"logged only, no incident: {key}", key=("pipeline_alert", key), event="alert.suppressed", reason="pipeline_restart",
                alert_key=key, change_at=pr["at"])
            continue
        firings = note_firing(state, key)                     # minden tuzeles szamit (a 30 perces szuneteltetes alatt is): ebbol latszik a flapping
        last_seen = state["recent_alert_keys"].get(key, 0)   # (nem 'last': az az utolso esemeny ideje, kulon valtozo kell)
        if time.time() - last_seen < 1800:
            metrics.ALERTS_SUPPRESSED.inc(reason="repeat")
            continue  # ugyanaz a riasztas 30 percen belul: nem triazsoljuk ujra
        state["incident_times"] = [t for t in state["incident_times"] if time.time() - t < 3600]
        if len(state["incident_times"]) >= CFG["MAX_INCIDENTS_PER_HOUR"]:
            log("incident cap reached (per hour): the rest is skipped", key="incident_cap", event="alert.suppressed", level="warning", reason="incident_cap")
            metrics.ALERTS_SUPPRESSED.inc(reason="incident_cap")
            continue
        labels = alert_labels(r.get("alerts", ""), r.get("alertname", ""))
        suppress, note = flap_decision(firings, labels, time.time() - last_seen)
        if suppress:
            STATUS["flapping_suppressed"] = STATUS.get("flapping_suppressed", 0) + 1
            metrics.ALERTS_SUPPRESSED.inc(reason="flapping")
            log(f"flapping alert skipped ({firings} firings / {CFG['FLAP_WINDOW_H']} h): {key}", event="alert.suppressed", reason="flapping",
                alert_key=key, firings=firings)
            try:
                vlogs.vl_insert([{"_time": iso(utcnow()), "pipeline": "ai", "kind": "alert_flapping", "alert_key": key, "firings": str(firings),
                            "_msg": f"[aiops] flapping alert skipped: {key} fired {firings} times in {CFG['FLAP_WINDOW_H']} h"}])
            except OSError as e:
                log(f"VictoriaLogs write failed: {e}", key="vl_insert", event="vl.insert.failed", level="error", error=type(e).__name__)
            continue
        state["recent_alert_keys"][key] = time.time()
        queue_alert(state, now, key, r.get("_msg", "") + note, labels, at=t.timestamp(), alerts=r.get("alerts", ""))
        log(f"alert queued: {key}", event="alert.queued", alert_key=key)


def queue_alert(state: State, now: dt.datetime, key: str, text: str, labels: list[dict[str, Any]], at: float | None = None, alerts: str = "") -> None:
    """Egy tuzelo riasztas: korrelacio mellett elemkent var a leulepedesi ablakra, egyebkent azonnal incidens-munka.
    at: a riasztas sajat ideje; alerts: a csoport nyers riasztasai (a kozos leallas felismeresehez, outage.py)."""
    import correlation
    cis: list = []
    if core.TOPOLOGY:
        vals = [str(v) for lab in labels for k, v in lab.items() if k != "alertname"]
        cis = correlation.resolve_cis(core.TOPOLOGY, [text] + vals)
    item = {"key": key, "text": text, "ts": time.time(), "cis": cis, "alert_labels": labels, "detector": None,
            "at": at if at is not None else time.time(), "all_labels": alert_labels(alerts, limit=50) if alerts else [], "direct": _is_direct(alerts)}
    if CFG["CORRELATE_MODE"] != "on" or not core.TOPOLOGY:
        _make_incident_job(state, now, [item])
        return
    state.setdefault("alert_items", []).append(item)


def _is_direct(alerts_json: str) -> bool:
    """Van-e a csoportban 'notify: direct' riasztas (a telefonra az aiops nelkul is elmegy)."""
    try:
        arr = json.loads(alerts_json) if alerts_json else []
    except ValueError:
        return False
    return any(isinstance(a, dict) and str((a.get("labels") or {}).get("notify", "")).lower() == "direct" for a in (arr if isinstance(arr, list) else []))


def _make_incident_job(state: State, now: dt.datetime, items: list[dict[str, Any]], common: dict[str, Any] | None = None) -> str | None:
    """Egy (vagy tobb, korrelalt) riasztas -> EGY incidens-munka. A bizonyitek elemenkent kerul be (alert_evidence).
    common: a kozos leallas (outage.py), amelynek ez az incidense: sajat ismetlodes-kulcsot kap, igy kesobbi (mar nem ide tartozo)
    riasztas nem olvadhat bele. -> a munka azonositoja, vagy None (ismetleskent osszevonva)"""
    import correlation
    first = items[0]
    import recurrence
    keys = list(dict.fromkeys(recurrence.item_key(it) for it in items))
    if common is not None:
        keys = [f"CommonRestart|{common['id']}"]
    recurs_of = _recurrence(now, items, keys) if common is None else None
    if recurs_of is False:
        return None
    corr = correlation.analyze(core.TOPOLOGY, items) if core.TOPOLOGY and (len(items) > 1 or first["cis"]) else None
    text = first["text"] if len(items) == 1 else first["text"] + f"\n(+{len(items) - 1} related alert(s) grouped into this incident)"
    windows = [it["detector"]["window_min"] for it in items if it.get("detector")]
    lookback = max([CFG["INCIDENT_LOOKBACK_MIN"]] + windows)
    if common is not None:      # a leallas eleje is latszodjon (legfeljebb 3 ora)
        text = f"{outage.headline(outage.facts(common))}\n(+{len(items)} related alert(s) grouped into this incident)"
        lookback = max(lookback, min(180, int(now.timestamp() - common["first_stop"]) // 60 + 5))
    labels = [lab for it in items for lab in it["alert_labels"]][:4]
    job = {"kind": "incident", "id": jobqueue.new_id(), "created": time.time(), "attempts": 0, "key": first["key"], "alert_text": text, "alert_labels": labels,
           "items": [{"text": it["text"], "alert_labels": it["alert_labels"], "detector": it["detector"]} for it in items][:12],
           "correlation": corr,
           "window_from": iso(now - dt.timedelta(minutes=lookback)), "window_to": iso(now), "keys": keys[:12]}
    if recurs_of:
        job["recurs_of"] = recurs_of
    if common is not None:
        job["outage"] = outage.facts(common)
    if len(items) == 1 and first["detector"]:
        job["detector"] = first["detector"]       # visszafele kompatibilis alak
    state["incident_times"] = [t for t in state.get("incident_times", []) if time.time() - t < 3600]
    state["incident_times"].append(time.time())
    state["pending"].append(job)
    metrics.INCIDENTS.inc(correlated="true" if len(items) > 1 else "false")
    log(f"incident scheduled: {first['key']} ({len(items)} alert(s))", event="incident.scheduled", alert_key=first["key"], alerts=len(items))
    return str(job["id"])


def _recurrence(now: dt.datetime, items: list[dict[str, Any]], keys: list[str]) -> str | bool | None:
    """Ismetlodo incidens (recurrence.py). -> False: osszevonva (nincs uj incidens); str: az uj incidens a korabbira hivatkozik;
    None: uj, onallo incidens. Barmilyen hiba: None (az ismetles-felismeres nem nyelhet el riasztast)."""
    mode = CFG.get("RECUR_MODE", "off")
    if mode not in ("link", "fold") or STORE is None:
        return None
    import recurrence
    try:
        parent = recurrence.find_parent(keys, CFG.get("RECUR_WINDOW_D", 7))
        if parent is None:
            return None
        state = (STORE.inc_meta([parent["id"]]).get(parent["id"]) or {}).get("state", "open")
        what = recurrence.decide(mode, parent, state)
        if what == "reopened":
            log(f"alert recurred after its incident was resolved: {keys[0]} (was {parent['id']})", event="incident.recurred_after_resolve",
                alert_key=keys[0], parent=parent["id"])
            return str(parent["id"])
        text = items[0]["text"] if len(items) == 1 else items[0]["text"] + f" (+{len(items) - 1} related)"
        n = recurrence.record(STORE, parent["id"], keys[0], redact(text), what)
    except Exception as e:  # noqa: BLE001 - lasd fent
        log(f"recurrence check failed: {type(e).__name__}: {e}", key="recur_err", event="recurrence.check.failed", level="warning", error=type(e).__name__)
        return None
    try:
        vlogs.vl_insert([{"_time": iso(utcnow()), "pipeline": "ai", "kind": "incident_recurrence", "parent": parent["id"], "alert_key": keys[0],
                          "mode": what, "occurrence": str(n), "_msg": f"[aiops] recurrence #{n} of {parent['id']}: {keys[0]}"}])
    except OSError as e:
        log(f"VictoriaLogs write failed: {e}", key="vl_insert", event="vl.insert.failed", level="error", error=type(e).__name__)
    if what == "fold":
        STATUS["recurrences_folded"] = STATUS.get("recurrences_folded", 0) + 1
        metrics.ALERTS_SUPPRESSED.inc(reason="recurrence")
        log(f"recurring alert folded into {parent['id']} (occurrence {n}): {keys[0]}", event="incident.folded", alert_key=keys[0],
            parent=parent["id"], occurrence=n)
        return False
    return str(parent["id"])


def flush_alerts(state: State, now: dt.datetime) -> None:
    """A leulepedesi ablakot kivaro riasztas-elemek csomagolasa incidensekke (a topologian at rokon elemek egyutt)."""
    items = state.get("alert_items") or []
    if not items:
        outage_check(state, now)
        return
    import correlation
    settle = CFG["CORRELATE_SETTLE_S"]
    groups = correlation.cluster(core.TOPOLOGY, items, window_s=CFG["CORRELATE_WINDOW_MIN"] * 60)
    done: set[int] = set()
    ripe = []
    for g in groups:
        newest = max(items[i]["ts"] for i in g)
        oldest = min(items[i]["ts"] for i in g)
        t = time.time()
        if t - newest >= settle or t - oldest >= 4 * settle:      # nem vart a vegtelensegig, ha folyamatosan jon ujabb
            ripe.append(g)
    if ripe:
        done |= outage_route(state, now, items, {i for g in ripe for i in g})
    for g in ripe:
        rest = [i for i in g if i not in done]
        if rest:
            _make_incident_job(state, now, [items[i] for i in sorted(rest, key=lambda i: items[i]["ts"])])
            done.update(rest)
    if done:
        state["alert_items"] = [it for i, it in enumerate(items) if i not in done]
    outage_check(state, now)


def outage_route(state: State, now: dt.datetime, items: list[dict[str, Any]], ripe: set[int]) -> set[int]:
    """Kozos leallas (outage.py): a hozza tartozo, leulepedett riasztasokbol az elso csomag incidens, a tobbi ahhoz csatlakozik.
    -> a kezelt elemek indexei (shadow modban mindig ures: a riasztasok a szokasos uton mennek). Hiba: ures."""
    outages = state.setdefault("outages", [])
    if not outage.enabled() or STORE is None:
        return set()
    try:
        found = outage.detect(now)
        if found:
            outage.absorb(outages, found, shadow=CFG["OUTAGE_MODE"] != "on")
    except Exception as e:  # noqa: BLE001 - a felismeres hibaja nem tarthat fel riasztast; a mar ismert leallas ervenyes marad
        log(f"common-restart check failed: {type(e).__name__}: {e}", key="outage_err", event="outage.check.failed", level="warning", error=type(e).__name__)
    done: set[int] = set()
    for o in sorted(outages, key=lambda x: -x["last_boot"]):
        try:
            mem = [i for i, it in enumerate(items) if i not in done and it.get("outage") != o["id"] and outage.belongs(o, it, core.TOPOLOGY)]
        except Exception as e:  # noqa: BLE001
            log(f"common-restart check failed: {type(e).__name__}: {e}", key="outage_err", event="outage.check.failed", level="warning", error=type(e).__name__)
            continue
        if not ripe & set(mem):
            continue
        lead = not o.get("opened")
        take = sorted(mem if lead else ripe & set(mem), key=lambda i: items[i]["ts"])      # az elso csomagba a meg varakozok is bekerulnek
        keys = ", ".join(items[i]["key"] for i in take)
        if o["shadow"]:
            log(f"common restart (shadow): {outage.headline(outage.facts(o))}: would {'open one incident from' if lead else 'join'}: {keys}",
                event="outage.shadow", action="open" if lead else "join", outage=o["id"], alerts=len(take), alert_keys=keys)
        elif lead:
            o["job"] = _make_incident_job(state, now, [items[i] for i in take], common=o)
        else:
            metrics.ALERTS_SUPPRESSED.inc(len(take), reason="outage")
            log(f"alert(s) joined the incident of the common restart {o['id']}: {keys}", event="outage.joined", outage=o["id"], alerts=len(take), alert_keys=keys)
        for i in take:
            items[i]["outage"] = o["id"]
            o["items"].append(dict(items[i], lead=lead))
        o["opened"] = True
        if not o["shadow"]:
            done.update(take)
    return done


def outage_check(state: State, now: dt.datetime) -> None:
    """A nyilvantartott kozos leallasok karbantartasa minden korben (OUTAGE_MODE=off mellett is, hogy a mar csatolt riasztas ne vesszen el):
    a csatolt riasztasok az incidens idovonalara, es utoellenorzes: ami az ablak utan is tuzel, kulon incidenst kap."""
    keep = []
    for o in state.get("outages") or []:
        try:
            if _outage_step(state, o, now):
                keep.append(o)
        except Exception as e:  # noqa: BLE001 - a kovetkezo korben ujra
            log(f"common-restart follow-up failed: {type(e).__name__}: {e}", key="outage_err", event="outage.check.failed", level="warning", error=type(e).__name__)
            keep.append(o)
    state["outages"] = keep


def _outage_step(state: State, o: dict[str, Any], now: dt.datetime) -> bool:
    """-> False, ha a leallassal nincs tobb teendo."""
    t = now.timestamp()
    if not o["shadow"] and o.get("opened") and not o.get("incident") and not o.get("closed") and not any(j.get("id") == o.get("job") for j in state["pending"]):
        # az incidens nem jott letre (a sorai zajnak szamitanak, lejart, hibas): a csatolt riasztasok a szokasos uton mennek tovabb
        o["closed"] = True
        for it in [x for x in o["items"] if not x["lead"]]:
            _outage_release(state, o, it, "")
        o["items"] = []
    for it in list(o["items"]):
        if o.get("incident") and not it["lead"] and not it.get("recorded"):
            STORE.inc_add_outage(o["incident"], {"alert_key": it["key"], "alert": redact(it["text"])[:300], "mode": "joined"})
            it["recorded"] = True
        due = outage.check_at(o, it)
        if t < due:
            continue
        try:
            firing = outage.still_firing(o, it, now)
        except (OSError, ValueError):
            if t < due + outage.GRACE_S:
                continue
            firing = True       # nem derult ki: inkabb egy folosleges incidens, mint egy elveszett riasztas
        o["items"].remove(it)
        if not firing:
            continue
        mins = int(t - o["last_boot"]) // 60
        if o["shadow"]:
            log(f"common restart (shadow): still firing {mins} min after the last boot, would get its own incident: {it['key']}",
                event="outage.shadow", action="release", outage=o["id"], alert_key=it["key"])
            continue
        if o.get("incident"):
            STORE.inc_add_outage(o["incident"], {"alert_key": it["key"], "alert": redact(it["text"])[:300], "mode": "released"})
        _outage_release(state, o, it, f" (still firing {mins} min after a common restart of {', '.join(sorted(o['hosts']))}"
                        + (f", see {o['incident']})" if o.get("incident") else ")"))
    return bool(o["items"]) or t <= o["last_boot"] + CFG["OUTAGE_WINDOW_MIN"] * 60 + 60


def _outage_release(state: State, o: dict[str, Any], item: dict[str, Any], note: str) -> None:
    """Egy csatolt riasztas vissza a szokasos utra (kulon incidens); kozos leallashoz mar nem csatlakozhat."""
    it = {k: v for k, v in item.items() if k not in ("lead", "recorded", "outage")}
    state["alert_items"] = (state.get("alert_items") or []) + [dict(it, text=it["text"] + note, ts=time.time(), no_outage=True)]
    log(f"alert released from the common restart {o['id']}: {it['key']}{note}", event="outage.released", outage=o["id"], alert_key=it["key"])


def pipeline_quiet(text: str, labels: list[dict[str, Any]] | None, t: dt.datetime) -> dict[str, Any] | None:
    """A riasztas a naplotovabbitas tunete, es a naplogyujto lanc PIPELINE_QUIET_MIN percen belul ujra letrejott -> a valtozas, kulonben None.
    Hiba: None (a riasztas feldolgozodik)."""
    try:
        import changes
        if not changes.is_pipeline_symptom(text, labels):
            return None
        return changes.pipeline_restart(t)
    except Exception as e:  # noqa: BLE001 - nem nyelhet el riasztast
        log(f"pipeline-restart check failed: {type(e).__name__}: {e}", key="pipe_err", event="pipeline.check.failed", level="warning",
            error=type(e).__name__)
        return None


def in_maintenance(text: str, labels: list[dict[str, Any]] | None) -> Any:
    """Aktiv karbantartasi ablakba esik-e (a topologian at, kereskor a fuggokkel)? -> az ablak vagy None. Hiba eseten None (feldolgozodik)."""
    try:
        import maintenance
        vals = [str(v) for lab in (labels or []) for k, v in lab.items() if k != "alertname"]
        return maintenance.match(core.TOPOLOGY, text, vals)
    except Exception as e:  # noqa: BLE001 - a karbantartas-ellenorzes hibaja nem nyelhet el riasztast
        log(f"maintenance check failed: {type(e).__name__}: {e}", key="maint_err", event="maintenance.check.failed", level="error", error=type(e).__name__)
        return None


def expire_jobs(state: State) -> None:
    keep = []
    for j in state["pending"]:
        ttl = CFG["DIGEST_JOB_TTL_S"] if j["kind"] == "digest" else CFG["INCIDENT_JOB_TTL_S"]
        if time.time() - j["created"] > ttl:
            log(f"expired job dropped: {j['kind']} {j.get('key', '')}", event="job.expired", level="warning", kind=j["kind"], alert_key=j.get("key") or None)
            metrics.JOBS.inc(kind=j["kind"], outcome="expired")
        else:
            keep.append(j)
    state["pending"] = keep


POOL = None   # a service_loop aktualis EndpointPool-ja; az ellenorzo szal ezt vizsgalja
STORE: Any = None   # a konzol tarja (service_loop allitja): az ismetlodo incidensek allapota es idovonala (recurrence.py)


_CHECK: dict[str, Any] = {"pool": None, "last": 0.0}


def endpoint_check_tick() -> None:
    """Egy lepes: ha a pool uj (vegpontlista / modell valtozas) vagy letelt az ENDPOINT_CHECK_S (15-600 mp), minden vegpont ellenorzese."""
    pool = POOL
    due = time.monotonic() - _CHECK["last"] >= max(15, min(600, CFG["ENDPOINT_CHECK_S"]))
    if pool is not None and (pool is not _CHECK["pool"] or due):
        pool.check_all()
        STATUS["endpoints"] = pool.status()
        _CHECK["pool"], _CHECK["last"] = pool, time.monotonic()
    if pool is not None and any(e["gen_blocked"] for e in pool.eps):
        pool.check_gen()                  # csak a gyanus / beragadt vegpontokon, a sajat visszalepesuk szerint
        STATUS["endpoints"] = pool.status()


def endpoint_check_loop() -> None:
    """Sajat szal: minden LLM-vegpont elerhetosegi proba az ENDPOINT_CHECK_S szerint, modellhivas nelkul; a valasz nelkul maradt munka utan probageneralas (az idokoz valtozasat <= 5 mp keses mellett veszi fel). Leall: lifecycle.stop_all()."""
    while not lifecycle.stopping():
        try:
            endpoint_check_tick()
        except Exception as e:  # noqa: BLE001 - a szal nem halhat meg
            log(f"endpoint check failed: {type(e).__name__}: {e}", key="ep_check", event="llm.endpoint.check.failed", level="error", error=type(e).__name__)
        lifecycle.sleep(5)


# ---------------------------------------------------------------- audit-masolat a VictoriaLogsba (P1/6)
AUDIT_OUT: list[dict] = []     # a meg el nem kuldott audit-esemenyek (a tar on_audit horga tolti; a fo ciklus kuldi)
AUDIT_LOCK = threading.Lock()
AUDIT_OUT_MAX = 10000          # ennyi felett (tartos VictoriaLogs-kieses) a legregebbiek elvesznek a masolatbol (a helyi audit megvan)
AUDIT_BATCH = 500
AUDIT_ANCHOR_S = 3600
_AUDIT_ANCHOR: dict[str, Any] = {"last": None, "hash": ""}   # last: monoton ido; None = meg nem volt (a monoton ora a gep indulasatol szamol, nem 0-hoz hasonlitjuk)


def queue_audit(ev: dict[str, Any]) -> None:
    """A tar (store.on_audit) hivja minden audit-bejegyzesnel: csak sorba allit, nem kuld (a tar zarja alatt fut)."""
    with AUDIT_LOCK:
        AUDIT_OUT.append(ev)
        if len(AUDIT_OUT) > AUDIT_OUT_MAX:
            n = len(AUDIT_OUT) - AUDIT_OUT_MAX
            del AUDIT_OUT[:n]
            metrics.AUDIT_SHIPPED.inc(n, outcome="dropped")


def flush_audit(store: Any) -> None:
    """Az audit-esemenyek (pipeline:ai kind:audit) es orankent a lanc vegenek horgonya (kind:audit_anchor) a VictoriaLogsba.
    Hibanal a sor megmarad, a kovetkezo korben ujra. SOHA nem dob kivetelt."""
    with AUDIT_LOCK:
        batch = AUDIT_OUT[:AUDIT_BATCH]
    if batch:
        evs = [{"_time": e["ts"], "pipeline": "ai", "kind": "audit", "audit_id": str(e["audit_id"]), "actor": e["actor"],
                "action": e["action"], "hash": e["hash"], "_msg": redact(f"[audit] {e['actor']} {e['action']}: {e['detail']}")[:2000]}
               for e in batch]
        try:
            vlogs.vl_insert(evs)
        except OSError as e:
            metrics.AUDIT_SHIPPED.inc(len(batch), outcome="error")
            log(f"audit copy to VictoriaLogs failed ({len(batch)} event(s), will retry): {e}", key="audit_ship", event="audit.copy.failed", level="warning",
                events=len(batch), error=type(e).__name__)
            return
        with AUDIT_LOCK:
            del AUDIT_OUT[:len(batch)]
        metrics.AUDIT_SHIPPED.inc(len(batch), outcome="ok")
    if store is None or (_AUDIT_ANCHOR["last"] is not None and time.monotonic() - _AUDIT_ANCHOR["last"] < AUDIT_ANCHOR_S):
        return
    try:
        head = store.audit_head()
        if head["hash"] and head["hash"] != _AUDIT_ANCHOR["hash"]:
            vlogs.vl_insert([{"_time": iso(utcnow()), "pipeline": "ai", "kind": "audit_anchor", "audit_id": str(head["id"]), "hash": head["hash"],
                        "_msg": f"[audit anchor] chain head #{head['id']} {head['hash']}"}])
            _AUDIT_ANCHOR["hash"] = head["hash"]
        _AUDIT_ANCHOR["last"] = time.monotonic()
    except Exception as e:  # noqa: BLE001
        log(f"writing the audit anchor failed: {type(e).__name__}: {e}", key="audit_anchor", event="audit.anchor.failed", level="warning", error=type(e).__name__)


def send_heartbeat(pool: Any, state: State) -> None:
    """Eletjel a tarba: a vmalert 'AIOpsDown' / 'AIOpsLLMUnavailable' szabalya ezt figyeli. SOHA nem dob kivetelt.

    Az 'llm_up' a vegpont aktualis (visszalepest tiszteletben tarto) probajabol jon, igy az ures sor mellett is friss."""
    try:
        up = pool.pick() is not None
        vlogs.vl_insert([{
            "_time": iso(utcnow()), "pipeline": "ai", "kind": "heartbeat",
            "_msg": f"[aiops heartbeat] llm_up={str(up).lower()} pending={len(state['pending'])}",
            "llm_up": "true" if up else "false", "pending": str(len(state["pending"])), "failed": str(len(state.get("failed") or [])), "version": __version__,
        }])
    except Exception as e:
        log(f"writing the heartbeat failed: {type(e).__name__}: {e}", key="heartbeat", event="heartbeat.failed", level="error", error=type(e).__name__)


def handle_commands(state: State) -> None:
    """A konzolbol erkezo parancsok feldolgozasa (a hatterszal sajat allapotat csak o modositja)."""
    while True:
        try:
            cmd = COMMANDS.get_nowait()
        except queue.Empty:
            return
        now = utcnow()
        if cmd.get("cmd") == "digest":
            hours = max(1, min(168, int(cmd.get("hours") or CFG["DIGEST_HOURS"])))
            state["pending"].append({"kind": "digest", "id": jobqueue.new_id(), "created": time.time(), "attempts": 0, "manual": True,
                                     "window_from": iso(now - dt.timedelta(hours=hours)), "window_to": iso(now)})
            log(f"manual digest scheduled ({hours} h)", event="digest.scheduled", hours=hours, manual=True)
        elif cmd.get("cmd") == "notify-test":
            ok = notify_test()
            STATUS["last_command"] = {"cmd": "notify-test", "ok": ok, "at": iso(now)}
        elif cmd.get("cmd") in ("job-retry", "job-drop"):
            jid = str(cmd.get("id") or "")
            ok = jobqueue.retry_failed(state, jid) if cmd["cmd"] == "job-retry" else jobqueue.drop_failed(state, jid)
            STATUS["last_command"] = {"cmd": cmd["cmd"], "id": jid, "ok": ok, "at": iso(now)}
            log(f"failed job {'requeued' if cmd['cmd'] == 'job-retry' else 'dropped'}: {jid}" if ok else f"{cmd['cmd']}: no failed job {jid}",
                event="job." + ("requeued" if cmd["cmd"] == "job-retry" else "dropped"), job_id=jid, ok=ok)


def run_next(state: State, known: Any, pool: Any, on_start: Callable[[dict[str, Any]], None] | None = None) -> str | None:
    """A sor kovetkezo munkaja (jobqueue.pick: eloszor incidens, a kesleltetett munkak kimaradnak). A munka kivetele nem allitja meg
    a sort: hibaszamlalo, kesleltetett ujraproba, JOB_MAX_ERRORS utan a hibas munkak listaja (P2/9). -> az eredmeny vagy None.
    on_start: a (lassu) futas elott hivodik: a sor a konzolon latszik, es a munka mar a lemezen van, ha kozben ujraindul."""
    job = jobqueue.pick(state)
    if job is None:
        return None
    jobqueue.mark_started(job)
    if on_start is not None:
        on_start(job)
    try:
        res = jobs.run_job(job, known, pool)
    except Exception as e:  # noqa: BLE001 - egy hibas munka ne allitsa meg a sort
        jobqueue.on_error(state, job, e)
        return "error"
    if res == "done":
        for o in state.get("outages") or []:
            if o.get("job") and o["job"] == job.get("id") and job.get("result_id"):
                o["incident"] = job["result_id"]
        jobqueue.remove(state, job)
    else:
        job["attempts"] = int(job.get("attempts") or 0) + 1
    return res


def call_recorder(store: Any) -> Callable[[dict[str, Any]], None]:
    """A modellhivas megorzese a konzol taraban (jobs.RECORD_CALL); PROMPT_KEEP_DAYS=0: nem tarol."""
    def record(call: dict[str, Any]) -> None:
        if CFG["PROMPT_KEEP_DAYS"] > 0:
            store.llm_call_add(call)
    return record


_PRUNE: dict[str, Any] = {"last": None, "days": None}


def prune_calls(store: Any, force: bool = False) -> None:
    """A lejart modellhivasok torlese orankent, es azonnal, ha a megorzesi ido valtozott."""
    days = CFG["PROMPT_KEEP_DAYS"]
    if force or _PRUNE["last"] is None or days != _PRUNE["days"] or time.monotonic() - _PRUNE["last"] >= 3600:
        _PRUNE.update(last=time.monotonic(), days=days)
        store.llm_prune(days)


def service_loop(get_known: Callable[[], Any], store: Any = None) -> None:
    """get_known: hivhato, ami az aktualis Known-t adja (a konfig valtozasat a konzol utan azonnal felveszi).
    store: a konfig-tar; ha van, az ujdonsag-eszlelo (novelty.py) is fut, es a napi osszefoglalo bemenete kap egy szakaszt.
    Leall (a mellekszalakkal egyutt): lifecycle.stop_all()."""
    global POOL, STORE
    STORE = store
    pool, pool_key = None, None
    state = load_state()
    jobs.CHECKPOINT = lambda: save_state(state)     # a munka a VictoriaLogs-iras utan, az ertesites elott menti az allapotot (P2/9)
    def publish(running: str | None = None) -> None:
        STATUS["pending"] = len(state["pending"])
        STATUS.update(jobqueue.snapshot(state, running=running))

    def on_start(job: dict[str, Any]) -> None:
        publish(job.get("id"))
        save_state(state)       # a kezi/utemezett munka a modellhivas elott a lemezre kerul: ujrainditas utan is megvan

    publish()
    if state["pending"] or state["failed"]:
        log(f"state loaded: {len(state['pending'])} queued job(s), {len(state['failed'])} failed", event="state.loaded",
            pending=len(state["pending"]), failed=len(state["failed"]))
    lifecycle.start(endpoint_check_loop, "endpoint-check")
    if store is not None:
        import novelty  # kesve: a novelty az aiops-ot importalja
        jobs.RECORD_CALL = call_recorder(store)
        core.DIGEST_EXTRAS = lambda t_from, t_to: novelty.digest_lines(store, t_from, t_to)  # noqa: E731
        # Sajat szal: az elozmeny-feltoltes lassu VictoriaLogs-lekerdezesei ne tartsak fel az incidenseket, a digestet, az eletjelet.
        lifecycle.start(novelty.run_loop, "novelty", args=(store, get_known))
        import supervisor
        supervisor.GET_KNOWN = get_known
        lifecycle.start(supervisor.run_loop, "supervisor", args=(store,))
    log(f"aiops starting: model {CFG['MODEL']}, endpoints {CFG['OLLAMA_URLS']}, digest {CFG['DIGEST_UTC']} UTC", event="service.start",
        model=CFG["MODEL"], version=__version__)
    last_poll = 0.0
    last_hb = None
    while not lifecycle.stopping():
        try:
            known = get_known()
            key = (tuple(CFG["OLLAMA_URLS"]), CFG["MODEL"])
            if key != pool_key:
                pool, pool_key = EndpointPool(CFG["OLLAMA_URLS"], CFG["MODEL"]), key
                POOL = pool
            now = utcnow()
            if CFG["HEARTBEAT_S"] and (last_hb is None or time.monotonic() - last_hb >= CFG["HEARTBEAT_S"]):
                last_hb = time.monotonic()
                send_heartbeat(pool, state)
            handle_commands(state)
            schedule_digest(state, now)
            if time.monotonic() - last_poll >= CFG["INCIDENT_POLL_S"]:
                last_poll = time.monotonic()
                poll_incidents(state, now, known)
            flush_alerts(state, now)
            expire_jobs(state)
            flush_audit(store)
            if store is not None:
                prune_calls(store)
            if state["pending"]:
                assert pool is not None     # a fenti 'key != pool_key' ag az elso korben mindig beallitja
                run_next(state, known, pool, on_start)
            publish()
            if pool is not None:
                STATUS["endpoints"] = pool.status()
            save_state(state)
        except Exception as e:  # a szolgaltatas ne haljon meg varatlan hibatol
            log(f"unexpected error: {type(e).__name__}: {e}", key="loop_error", event="service.loop.error", level="error", error=type(e).__name__)
        WAKE.wait(CFG["LOOP_S"])
        WAKE.clear()
    flush_audit(None)       # a leallasig keletkezett audit-esemenyek (horgony nelkul)
    try:
        save_state(state)
    except Exception as e:  # noqa: BLE001
        log(f"saving the state at shutdown failed: {type(e).__name__}: {e}", key="loop_error", event="state.save.failed", level="error", error=type(e).__name__)
    log("aiops stopping", event="service.stop")


def run_once(what: str, known: Any, hours: float = 24, dry_run: bool = False) -> int:
    """Egyszeri futtatasok a parancssorbol (--once input|digest|notify-test). -> kilepesi kod"""
    if what == "notify-test":
        return 0 if notify_test() else 2
    now = utcnow()
    t_from = now - dt.timedelta(hours=hours)
    if what == "input":
        if isinstance(sys.stdout, io.TextIOWrapper):
            sys.stdout.reconfigure(encoding="utf-8")
        print(prefilter.build_input(known, t_from, now))
        return 0
    pool = EndpointPool(CFG["OLLAMA_URLS"], CFG["MODEL"])
    job = {"kind": "digest", "window_from": iso(t_from), "window_to": iso(now)}
    res = jobs.run_job(job, known, pool, dry_run=dry_run)
    log(f"result: {res}", event="cli.result", result=str(res))
    return 0 if res == "done" else 2


def main() -> int:
    """Onallo CLI (fajl-alapu known.json); a szolgaltatas es a konzol a main.py-bol indul."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", choices=["input", "digest", "notify-test"], required=True)
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    return run_once(args.once, Known(), args.hours, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
