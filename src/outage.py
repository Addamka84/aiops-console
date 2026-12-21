"""Kozos leallas (2.1.0-alpha.16): ha tobb gep kozel egyszerre indul ujra (aramszunet, kozos ujrainditas), a kovetkezmenyei EGY incidensbe
kerulnek. 2026-12-19: egy aramszunet utan harom kulon incidens nyilt (naplovesztes, NFS, ujraindulas), kettonel rossz okkal vagy
tul magas sulyossaggal. Terv: docs/aiops-kozos-leallas-terv.md.

OUTAGE_MODE: off | shadow (alap: csak naplozza, mit vonna ossze; event outage.shadow) | on.
1. Felismeres (detect): legalabb OUTAGE_MIN_HOSTS gep boot-ideje OUTAGE_SPREAD_MIN percen belul van, es az utolso legfeljebb
   OUTAGE_WINDOW_MIN perce volt. A boot-ido a VictoriaMetricsbol jon: a HostRebooted riasztas kesobb erkezhet, mint a tunetek.
2. Hozzatartozas (belongs): a leallas utan erkezett riasztas, amelynek eszkoze ujraindult vagy ujraindult geptol fugg (topologia), vagy a
   naplotovabbitas tunete, es a naplogyujto gepe is ujraindult. Egy csoportos riasztas MINDEN elemenek hozza kell tartoznia.
3. Az elso csomagbol lesz az incidens (az okot es az idoket a kod adja a modellnek), a tobbi csak az idovonalara kerul.
4. Utoellenorzes (due / still_firing): ami az ablak utan is tuzel, abbol rendes, kulon incidens nyilik.
Barmilyen hiba eseten a riasztas a szokasos uton megy; ez a modul riasztast nem dobhat el."""
import datetime as dt
import json
import re
from collections.abc import Callable
from typing import Any

import changes
import core
import correlation
import vlogs
import vmetrics
from alertev import alert_labels
from core import CFG, SEVERITIES, iso

Outage = dict[str, Any]

NEVER = ("DiskSmartFailed",)                      # valodi hardverhiba: soha nem a leallas kovetkezmenye
# A naplogyujto sajat tunete ujraindulas utan. 'notify: direct' riasztas (a telefonra az aiops nelkul is elmegy), megis osszevonhato.
PIPELINE_ALERTS = ("VictoriaLogsDroppingRows",)
LOOKBACK_MIN = {"VictoriaLogsDroppingRows": 60}   # a konzolon kivul elo szabalyok visszatekintese (perc)
RESOLVE_SLACK_MIN = 6                             # az Alertmanager 5 percenkent kuldi a csoport valtozasait (group_interval)
GRACE_S = 1800                                    # ennyi ideig probaljuk ujra az utoellenorzest, ha a VictoriaLogs nem valaszol
SAME_BOOT_S = 60                                  # a boot-ido nehany mp-et mozoghat (orajaritas)

PROMPT_EXTRA = """
A "Common restart" section lists hosts that restarted at almost the same time. It was computed from their boot times: treat it as the cause of this incident. Alerts of those hosts, and of the services and hosts that depend on them, in these minutes are its consequences: describe them as such, do not look for a separate cause for each, and do not call it a network failure or a storage fault. The measurements cannot tell a power outage from a planned joint reboot: say that several hosts restarted together, and do not claim a power outage. Report an unrelated or a persisting problem separately only if the log lines show it."""


def _s(key: str) -> int:
    return int(CFG[key]) * 60


def enabled() -> bool:
    return CFG.get("OUTAGE_MODE", "off") in ("shadow", "on") and bool(CFG.get("VM_URL")) and bool(core.TOPOLOGY)


def _dt(ts: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc)


def _values(rows: list[dict[str, Any]]) -> dict[str, float]:
    out: dict[str, float] = {}
    for r in rows:
        inst = str(r.get("metric", {}).get("instance", ""))
        v = vmetrics._f((r.get("value") or [None, None])[1])
        if vmetrics.INSTANCE_RX.match(inst) and v is not None:
            out[inst] = v
    return out


def group(boots: dict[str, float], now: float) -> dict[str, float] | None:
    """A legnagyobb (azonos meretnel a kesobbi) csoport, amelynek boot-idei OUTAGE_SPREAD_MIN percen belul vannak."""
    pts = sorted((b, h) for h, b in boots.items() if b <= now + SAME_BOOT_S)
    best: list[tuple[float, str]] = []
    for i, (b0, _) in enumerate(pts):
        g = [p for p in pts[i:] if p[0] - b0 <= _s("OUTAGE_SPREAD_MIN")]
        if len(g) >= CFG["OUTAGE_MIN_HOSTS"] and now - g[-1][0] <= _s("OUTAGE_WINDOW_MIN") and len(g) >= len(best):
            best = g
    return {h: b for b, h in best} or None


def detect(now: dt.datetime, get: Callable[..., list] | None = None) -> Outage | None:
    """A mostani kozos leallas vagy None. VictoriaMetrics-hiba: OSError / ValueError (a hivo a szokasos uton megy tovabb)."""
    get = get or vmetrics._get
    t = now.timestamp()
    job = f'job="{CFG.get("METRIC_NODE_JOB", "node")}"'
    boots = _values(get("/api/v1/query", {"query": f"max by(instance)(node_boot_time_seconds{{{job}}})", "time": int(t)}))
    hosts = group(boots, t)
    if not hosts:
        return None
    out: dict[str, dict[str, Any]] = {}
    for h, boot in hosts.items():       # az utolso minta a boot elott: a leallas ideje (nincs korabbi minta: nem ismert)
        q = f'max by(instance)(tlast_over_time(node_boot_time_seconds{{{job},instance="{h}"}}[1d]))'
        out[h] = {"boot": boot, "stopped": _values(get("/api/v1/query", {"query": q, "time": int(boot)})).get(h)}
    first_stop = min(float(x["stopped"] or x["boot"]) for x in out.values())
    before = _values(get("/api/v1/query", {"query": f"max by(instance)(max_over_time(node_boot_time_seconds{{{job}}}[10m]))", "time": int(first_stop)}))
    return {"hosts": out, "first_stop": first_stop, "last_boot": max(hosts.values()), "missing": sorted(set(before) - set(boots)), "items": []}


def absorb(outages: list[Outage], found: Outage, shadow: bool) -> Outage:
    """A felismert leallas a nyilvantartasba: ha valamelyik gep ugyanazzal a boot-idovel mar szerepel, azt frissiti (kesobb erkezo gep)."""
    for o in outages:
        if any(h in o["hosts"] and abs(o["hosts"][h]["boot"] - x["boot"]) <= SAME_BOOT_S for h, x in found["hosts"].items()):
            o["hosts"] = {**o["hosts"], **found["hosts"]}
            o["first_stop"] = min(o["first_stop"], found["first_stop"])
            o["last_boot"] = max(o["last_boot"], found["last_boot"])
            o["missing"] = [h for h in found["missing"] if h not in o["hosts"]]
            return o
    found["id"] = iso(_dt(min(x["boot"] for x in found["hosts"].values())))
    found["shadow"] = shadow
    outages.append(found)
    return found


def _related_check(o: Outage, topo: Any) -> Callable[[list[str]], bool | None]:
    """-> f(szovegek): True = ujraindult vagy attol fuggo eszkoz, False = csak mas eszkoz, None = nincs felismerheto eszkoz."""
    affected: set[str] = set()
    for h in o["hosts"]:
        for ci in correlation.resolve_cis(topo, [h]):
            affected |= {ci, *correlation.topo_down(topo, ci)}
    names = re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(re.escape(h) for h in o["hosts"]) + r")(?![A-Za-z0-9_-])", re.I)

    def check(texts: list[str]) -> bool | None:
        cis = correlation.resolve_cis(topo, texts)
        if affected & set(cis) or any(names.search(t) for t in texts):      # a gep a topologiaban nem szereplo is lehet
            return True
        return False if cis else None
    return check


def _collector_restarted(o: Outage, topo: Any) -> bool:
    """A naplogyujto lanc valamelyik kontenerenek gepe ujraindult-e (topologia: runs_on)."""
    hosts = {ci for h in o["hosts"] for ci in correlation.resolve_cis(topo, [h])}
    return any((topo.assets.get(c) or {}).get("runs_on") in hosts for c in changes.pipeline_containers())


def _labels(item: dict[str, Any]) -> list[dict[str, Any]]:
    return [lab for lab in item.get("all_labels") or item.get("alert_labels") or [] if isinstance(lab, dict)]


def _name(item: dict[str, Any]) -> str:
    return str(item.get("key", "")).split("|", 1)[0]


def belongs(o: Outage, item: dict[str, Any], topo: Any) -> bool:
    """A riasztas a leallas kovetkezmenye-e (lasd a modul leirasat, 2. pont)."""
    at = float(item.get("at") or item["ts"])
    if o.get("closed") or item.get("no_outage") or not o["first_stop"] <= at <= o["last_boot"] + _s("OUTAGE_WINDOW_MIN"):
        return False
    labels, name = _labels(item), _name(item)
    if ({name} | {str(lab.get("alertname", "")) for lab in labels}) & set(NEVER):
        return False
    if item.get("direct") and name not in PIPELINE_ALERTS:
        return False
    check, collector = _related_check(o, topo), _collector_restarted(o, topo)
    hit = False
    for lab in labels:
        if collector and (str(lab.get("alertname", "")) in PIPELINE_ALERTS or changes.is_pipeline_symptom("", [lab])):
            hit = True
            continue
        rel = check([str(v) for k, v in lab.items() if k not in ("alertname", "severity")])
        if rel is False:                # a csoportban mas gep riasztasa is van: nem vonhato ossze
            return False
        hit = hit or bool(rel)
    return hit or bool(check([str(item.get("text", ""))]))


def _hhmm(ts: float) -> str:
    return _dt(ts).strftime("%H:%M")


def facts(o: Outage) -> dict[str, Any]:
    """A munkaba es az incidensfejbe kerulo, JSON-kent tarolhato leiras."""
    return {"hosts": [{"host": h, "stopped": iso(_dt(x["stopped"])) if x.get("stopped") else None, "booted": iso(_dt(x["boot"]))}
                      for h, x in sorted(o["hosts"].items(), key=lambda kv: kv[1]["boot"])], "missing": list(o["missing"])}


def headline(f: dict[str, Any]) -> str:
    hosts = [str(h["host"]) for h in f["hosts"]]
    times = sorted(str(h["booted"])[11:16] for h in f["hosts"])
    return (f"{len(hosts)} hosts restarted together ({', '.join(hosts)}; booted {times[0]}-{times[-1]} UTC)"
            + (f"; not back yet: {', '.join(f['missing'])}" if f["missing"] else ""))


def describe(f: dict[str, Any]) -> list[str]:
    """A modell bemenetenek szakasza."""
    lines = ["== Common restart (computed from the boot times of the hosts; the cause of this incident):"]
    for h in f["hosts"]:
        lines.append(f"- {h['host']}: " + (f"last seen {h['stopped'][11:16]} UTC, " if h.get("stopped") else "") + f"booted {h['booted'][11:16]} UTC")
    lines.append(f"- not back yet: {', '.join(f['missing'])}" if f["missing"] else "- every host that was running before is back")
    return lines


def cap_severity(issues: list[dict[str, Any]], f: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """A kozos leallas incidensenek sulyossaga: legfeljebb medium, ha minden gep visszajott, kulonben legfeljebb high."""
    cap = "high" if f["missing"] else "medium"
    out, notes = [], []
    for i in issues:
        sev = i.get("severity")
        if sev in SEVERITIES and SEVERITIES.index(sev) > SEVERITIES.index(cap):
            notes.append(f"common restart: '{str(i.get('title', ''))[:60]}' {sev} -> {cap}")
            i = dict(i, severity=cap)
        out.append(i)
    return out, notes


# ---------------------------------------------------------------- utoellenorzes

def lookback_min(alertname: str) -> int:
    """Mennyi idore tekint vissza a riasztas szabalya (perc): ennyivel a hiba megszunese utan is tuzelhet meg."""
    rule = core.RULES.get(alertname) or {}
    if rule.get("window_min") and rule.get("kind") != "raw":
        return int(rule["window_min"])
    spans = [int(n) * (60 if u == "h" else 1) for n, u in re.findall(r"_time:(\d+)([mh])\b", str(rule.get("query", "")))]
    return max(spans, default=LOOKBACK_MIN.get(alertname, 0))


def check_at(o: Outage, item: dict[str, Any]) -> float:
    """Ekkor donthető el, hogy a riasztas megszunt-e: az ablak vege, de a hosszabb visszatekintesu szabalynal az utan."""
    back = lookback_min(_name(item))
    return float(o["last_boot"]) + max(_s("OUTAGE_WINDOW_MIN"), (back + RESOLVE_SLACK_MIN) * 60 if back else 0)


def still_firing(o: Outage, item: dict[str, Any], now: dt.datetime) -> bool:
    """A riasztas (barmelyik eleme) utolso ismert allapota tuzelo-e. Ismeretlen elem: igen (a biztonsagos oldal). VictoriaLogs-hiba: kivetel."""
    name, _, root = str(item.get("key", "")).partition("|")
    rows = vlogs.vl_query(f"_time:[{iso(_dt(o['first_stop'] - 60))}, {iso(now)}] appname:=alert alertname:={json.dumps(name)} "
                          "| sort by (_time) | fields _time, alert_status, alert_root, alerts | limit 1000", timeout=10)
    last: dict[str, str] = {}
    whole = "firing"
    for r in rows:
        if str(r.get("alert_root") or "") != root:
            continue
        whole = str(r.get("alert_status") or "firing")
        try:
            arr = json.loads(r.get("alerts") or "[]")
        except ValueError:
            continue
        for a in arr if isinstance(arr, list) else []:
            for lab in alert_labels(json.dumps([a]), limit=1):
                last[json.dumps(lab, sort_keys=True)] = str(a.get("status") or whole)
    labels = [lab for lab in _labels(item) if set(lab) - {"alertname"}]
    if not labels:
        return whole != "resolved"
    return any(last.get(json.dumps(lab, sort_keys=True), "firing") != "resolved" for lab in labels)
