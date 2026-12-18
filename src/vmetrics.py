"""Gepmetrikak az incidens-elemzeshez (metrika-grafana terv, 3. fazis): a riasztasban, a korrelacioban es a bizonyito sorokban szereplo
gepek node_exporter-metrikai (a HA Pi Glances- es az OPNsense FreeBSD-metrikai a logstack 'normalize' rogzito szabalyaival
node_exporter-nevekre hozva) a VictoriaMetricsbol, az incidens elotti ablakbol (alapbol 60 perc), az elozo nap atlagahoz merve.

A modell rovid, rogzitett formaju sorokat kap: gepenkent egy sort, "ABNORMAL" jelolessel, ha valami eltér (megtelo lemez, tartos CPU-
vagy memorianyomas, I/O-telites, halozati hiba, a gep vagy az exporter nem valaszol), kulonben "normal" + a fobb ertekek (ez kizarja
az eroforras-okot). A pillanatkep (snapshot) az incidensfejbe is bekerul: a konzol megmutatja, mit latott a modell.

Kikapcsolva, ha a VM_URL ures vagy METRIC_CONTEXT=off. A VictoriaMetrics hibaja soha nem rontja el a munkat: a blokk kimarad.
Csak rogzitett, kodban levo lekerdezesek futnak; a gepnev a VictoriaMetrics sajat 'instance' listajabol jon (szabad szoveg nem kerul
a lekerdezesbe)."""
import datetime as dt
import json
import re
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

import metrics
from core import CFG, iso, log

MAX_HOSTS = 3
STEP_S = 60

_FS = 'fstype=~"ext4|xfs|btrfs|zfs",mountpoint!~"/export.*"'
# kulcs -> (PromQL a {sel} helyen a gep-szurovel, csoportosito cimkek)
QUERIES: dict[str, str] = {
    "up": 'up{{{sel}}}',
    # CPU-szamlalo nelkuli forras (HA Pi Glances, a logstack 'normalize' szabalyai): a rogzitett szazalek / magszam a tartalek
    "cpu": '100*(1-avg by(instance)(rate(node_cpu_seconds_total{{{sel},mode="idle"}}[5m])))'
           ' or max by(instance)(instance:cpu_busy:percent{{{sel}}})',
    "load": 'max by(instance)(node_load5{{{sel}}}) / (count by(instance)(node_cpu_seconds_total{{{sel},mode="idle"}})'
            ' or max by(instance)(instance:cpu_cores:count{{{sel}}}))',
    "mem": '100*(1-max by(instance)(node_memory_MemAvailable_bytes{{{sel}}})/max by(instance)(node_memory_MemTotal_bytes{{{sel}}}))',
    "swap": '100*(1-max by(instance)(node_memory_SwapFree_bytes{{{sel}}})/(max by(instance)(node_memory_SwapTotal_bytes{{{sel}}})>0))',
    "disk": '100*(1-max by(instance,mountpoint)(node_filesystem_avail_bytes{{{sel},' + _FS + '}})'
            '/max by(instance,mountpoint)(node_filesystem_size_bytes{{{sel},' + _FS + '}}))',
    "io": '100*max by(instance)(rate(node_disk_io_time_seconds_total{{{sel}}}[5m]))',
    "neterr": 'sum by(instance)(rate(node_network_receive_errs_total{{{sel}}}[5m])+rate(node_network_transmit_errs_total{{{sel}}}[5m]))',
    # ujraindulas: a rendszerindulas ideje az ablakba esik (Linux es FreeBSD exporter is adja)
    "boot": 'max by(instance)(node_boot_time_seconds{{{sel}}})',
}
# Eltereshatarok: (forro ertek, legalabb ennyi perc felette) vagy a 24 h atlagtol valo elteres
HOT = {"cpu": 85.0, "load": 1.5, "io": 90.0}
HOT_MIN = 5
MEM_MAX = 90.0
SWAP_MAX, SWAP_RISE = 50.0, 10.0
DISK_FULL, DISK_RISE = 90.0, 5.0
CPU_RISE = 30.0
NETERR = 0.1
TOP_CONTAINERS = 3
# Kontener-metrikak (cAdvisor, 2.1.0-alpha.15): OOM-kill mindig, a legnagyobb fogyasztok csak memoria- / CPU-nyomasnal
CQUERIES: dict[str, str] = {
    "oom": 'sum by(instance,name)(increase(container_oom_events_total{{{sel}}}[{m}m])) > 0',
    "mem": 'topk by(instance)(' + str(TOP_CONTAINERS) + ', max by(instance,name)(max_over_time(container_memory_working_set_bytes{{{sel}}}[{m}m])))',
    "mem_base": 'max by(instance,name)(avg_over_time(container_memory_working_set_bytes{{{sel}}}[24h] offset {m}m))',
    "cpu": 'topk by(instance)(' + str(TOP_CONTAINERS) + ', max by(instance,name)(max_over_time(rate(container_cpu_usage_seconds_total{{{sel}}}[5m])[{m}m:1m])))',
}
BOOT_JITTER_S = 60      # a boot-ido orajaritas miatt nehany mp-et mozoghat: ennel kisebb valtozas nem ujraindulas

INSTANCE_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

PROMPT_EXTRA = """
A "Host metrics" section shows resource usage measured on the hosts (node_exporter) before the alert, compared with the previous day. Use it to confirm or rule out resource causes (full disk, memory pressure, CPU or I/O saturation, a host that stopped answering). Name a metric as the cause ONLY if its line says ABNORMAL and its timing fits the alert; "normal" means that host's resources are not the cause. A "host rebooted" flag means the host was down and started again at that time (a crash, a power loss or a planned restart; the metrics alone cannot tell which): alerts of that host and of the services depending on it in the same minutes are its consequence. Container lines (cAdvisor) name the containers that used the most memory or CPU on an abnormal host, or that were OOM-killed: a container OOM kill is a cause only for that container's own failures. Never invent metric values."""


def enabled() -> bool:
    return bool(CFG.get("VM_URL")) and CFG.get("METRIC_CONTEXT", "on") == "on"


def _get(path: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    """Egy VictoriaMetrics-lekerdezes -> data.result. Hiba: OSError / ValueError."""
    req = urllib.request.Request(CFG["VM_URL"] + path + "?" + urllib.parse.urlencode(params))
    try:
        with urllib.request.urlopen(req, timeout=CFG.get("VM_TIMEOUT", 5)) as r:
            body = json.load(r)
    except (OSError, ValueError):
        metrics.VM_REQUESTS.inc(outcome="error")
        raise
    if not isinstance(body, dict) or body.get("status") != "success":
        metrics.VM_REQUESTS.inc(outcome="error")
        raise ValueError(f"VictoriaMetrics: {str(body)[:200]}")
    metrics.VM_REQUESTS.inc(outcome="ok")
    res = (body.get("data") or {}).get("result") or []
    return res if isinstance(res, list) else []


def _sel(hosts: list[str]) -> str:
    return f'job="{CFG.get("METRIC_NODE_JOB", "node")}",instance=~"{"|".join(re.escape(h) for h in hosts)}"'


def _csel(hosts: list[str]) -> str:
    return f'job="{CFG.get("METRIC_CONTAINER_JOB", "cadvisor")}",instance=~"{"|".join(re.escape(h) for h in hosts)}",name!=""'


def _mb(v: float) -> str:
    return f"{v / 1e9:.1f} GB" if v >= 1e9 else f"{v / 1e6:.0f} MB"


def containers(snap: dict[str, Any], end: int, get: Callable[..., list]) -> None:
    """A gepek kontener-adatai a pillanatkepbe (m["containers"]) es a jelzesek koze: OOM-kill az ablakban (mindig), a legtobb memoriat /
    CPU-t hasznalo kontenerek, ha a gepnek memoria-/swap- vagy CPU-jelzese van. cAdvisor nelkuli gepnel (HA Pi, NAS) nincs adat: csendben kimarad."""
    hosts = list(snap["hosts"])
    m_min = snap["minutes"]

    def q(key: str, hs: list[str]) -> list[dict[str, Any]]:
        return get("/api/v1/query", {"query": CQUERIES[key].format(sel=_csel(hs), m=m_min), "time": end}) if hs else []

    def rows(res: list[dict[str, Any]]) -> list[tuple[str, str, float]]:
        out = []
        for r in res:
            mt = r.get("metric", {})
            v = _f((r.get("value") or [None, None])[1])
            if mt.get("instance") in snap["hosts"] and mt.get("name") and v is not None:
                out.append((str(mt["instance"]), str(mt["name"])[:60], v))
        return out

    for inst, name, v in rows(q("oom", hosts)):
        snap["hosts"][inst].setdefault("containers", {}).setdefault("oom", []).append({"name": name, "count": int(round(v))})
    mem_hosts = [h for h in hosts if any(f.startswith(("memory used", "swap used")) for f in snap["hosts"][h].get("flags", []))]
    cpu_hosts = [h for h in hosts if any(f.startswith(("CPU max", "load ")) for f in snap["hosts"][h].get("flags", []))]
    base = {(i, n): v for i, n, v in rows(q("mem_base", mem_hosts))}
    for inst, name, v in sorted(rows(q("mem", mem_hosts)), key=lambda x: -x[2]):
        b = base.get((inst, name))
        snap["hosts"][inst].setdefault("containers", {}).setdefault("mem", []).append(
            {"name": name, "max": round(v), "base": None if b is None else round(b)})
    for inst, name, v in sorted(rows(q("cpu", cpu_hosts)), key=lambda x: -x[2]):
        snap["hosts"][inst].setdefault("containers", {}).setdefault("cpu", []).append({"name": name, "max": round(v, 2)})
    for m in snap["hosts"].values():
        c = m.get("containers") or {}
        if c.get("oom"):
            m["flags"].append("container OOM-killed in the window: " + ", ".join(f"{x['name']} ({x['count']}x)" for x in c["oom"]))
        if c.get("mem"):
            m["flags"].append("top memory containers (window max): " + ", ".join(
                x["name"] + " " + _mb(x["max"]) + ("" if x["base"] is None else f" (24h avg {_mb(x['base'])})") for x in c["mem"]))
        if c.get("cpu"):
            m["flags"].append("top CPU containers (window max): " + ", ".join(f"{x['name']} {x['max']:.2f} cores" for x in c["cpu"]))


def node_hosts(at: dt.datetime, get: Callable[..., list] | None = None) -> list[str]:
    """A VictoriaMetricsben ismert node-gepek (az utolso 2 oraban volt 'up' adatuk)."""
    get = get or _get
    job = CFG.get("METRIC_NODE_JOB", "node")
    res = get("/api/v1/query", {"query": f'max by(instance)(max_over_time(up{{job="{job}"}}[2h]))', "time": int(at.timestamp())})
    return sorted({str(r.get("metric", {}).get("instance", "")) for r in res} - {""})


def pick_hosts(job: dict[str, Any], evidence: dict[str, Any] | None, available: list[str], limit: int = MAX_HOSTS) -> list[str]:
    """Az incidenshez tartozo gepek a node-gepek kozul, fontossagi sorrendben: a korrelacio gyokere, a riasztas(ok) szovege es cimkei,
    a korrelalt CI-k, vegul a bizonyito sorok gepei. Egesz szavas, kis-nagybetu-fuggetlen egyezes."""
    corr = job.get("correlation") or {}
    parts: list[str] = [str(corr.get("root") or "")]
    parts.append(str(job.get("alert_text", "")))
    for it in job.get("items") or []:
        parts.append(str(it.get("text", "")))
        for lab in it.get("alert_labels") or []:
            parts.extend(str(v) for v in (lab or {}).values())
    for lab in job.get("alert_labels") or []:
        parts.extend(str(v) for v in (lab or {}).values())
    parts.extend(str(c) for c in (corr.get("cis") or []))
    parts.extend(str(x).split("|", 1)[0] for x in ((evidence or {}).get("kept") or []))
    found: list[str] = []
    for text in parts:
        low = text.lower()
        hits = []
        for h in available:
            if h in found or not INSTANCE_RX.match(h):
                continue
            m = re.search(r"(?<![A-Za-z0-9_-])" + re.escape(h.lower()) + r"(?![A-Za-z0-9_-])", low)
            if m:
                hits.append((m.start(), h))
        found.extend(h for _, h in sorted(hits))
        if len(found) >= limit:
            break
    return found[:limit]


def _f(v: Any) -> float | None:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if x == x else None   # NaN ki


def _mount(m: str) -> str:
    """A hosszu OMV-csatolasi pontok (/srv/dev-disk-by-uuid-<uuid>) rovidites a promptba."""
    return re.sub(r"(dev-disk-by-uuid-[0-9a-f]{8})[0-9a-f-]+", r"\1", m)[:60]


def collect(hosts: list[str], t_to: dt.datetime, minutes: int, get: Callable[..., list] | None = None) -> dict[str, Any]:
    """A pillanatkep: gepenkent metrikak (last, max, base = az elozo nap atlaga, hot_min = percek a hatar folott)."""
    get = get or _get
    sel = _sel(hosts)
    end = int(t_to.timestamp())
    start = end - minutes * 60
    expected = minutes * 60 // STEP_S + 1
    snap: dict[str, Any] = {"at": iso(t_to), "minutes": minutes, "hosts": {h: {} for h in hosts}}
    for key, tmpl in QUERIES.items():
        q = tmpl.format(sel=sel)
        rng = get("/api/v1/query_range", {"query": q, "start": start, "end": end, "step": f"{STEP_S}s"})
        # 'up'-nal a "base" azt jelzi, volt-e a gepnek adata az ablak ELOTT (24 oran belul): ha nem, ujonnan felvett gep,
        # es az ablak eleji hiany nem leallas (2026-12-14: a nihil es a projektor az elso percben "60 perce nem valaszol" volt).
        bq = f"max_over_time(({q})[24h] offset {minutes}m)" if key == "up" else f"avg_over_time(({q})[24h:5m] offset {minutes}m)"
        base_rows = [] if key == "boot" else get("/api/v1/query", {"query": bq, "time": end})
        base = {(r.get("metric", {}).get("instance"), r.get("metric", {}).get("mountpoint", "")): _f((r.get("value") or [None, None])[1])
                for r in base_rows}
        for r in rng:
            inst = r.get("metric", {}).get("instance")
            if inst not in snap["hosts"]:
                continue
            pts = [(v[0], _f(v[1])) for v in r.get("values") or [] if isinstance(v, list) and len(v) == 2]
            vals = [x for _, x in pts if x is not None]
            if not vals:
                continue
            if key == "boot":
                b = _boot(pts, start, end)
                if b:
                    snap["hosts"][inst]["boot"] = b
                continue
            mount = r.get("metric", {}).get("mountpoint", "")
            row: dict[str, Any] = {"last": round(vals[-1], 2), "max": round(max(vals), 2), "min": round(min(vals), 2), "n": len(vals),
                   "base": None if base.get((inst, mount)) is None else round(base[(inst, mount)] or 0.0, 2)}
            if key in HOT:
                row["hot_min"] = sum(1 for x in vals if x >= HOT[key]) * STEP_S // 60
            if key == "up":
                missing = max(0, expected - len(vals))
                if row["base"] is None:     # uj gep: az elso minta elotti resz nem leallas
                    first = _f(next((t for t, x in pts if x is not None), start)) or start
                    missing = max(0, missing - max(0, -(-int(first - start) // STEP_S)))   # felfele kerekitve (a VM a lepesracshoz igazit)
                    row["new"] = True
                row["down_min"] = (sum(1 for x in vals if x < 1) + missing) * STEP_S // 60
            if key == "disk":
                row["mount"] = _mount(str(mount))
                snap["hosts"][inst].setdefault("disks", []).append(row)
            else:
                snap["hosts"][inst][key] = row
    for h, m in snap["hosts"].items():
        if "up" not in m:     # egyetlen 'up' minta sincs az ablakban: a gep / az exporter vegig nem valaszolt
            m["up"] = {"last": 0.0, "max": 0.0, "min": 0.0, "n": 0, "base": None, "down_min": minutes}
        disks = m.pop("disks", [])
        if disks:
            flagged = [d for d in disks if _disk_flag(d)]
            m["disk"] = max(flagged or disks, key=lambda d: d["last"])
        m["flags"] = flags(m)
    try:
        containers(snap, end, get)
    except (OSError, ValueError, KeyError, TypeError) as e:     # a kontener-adat kiegeszites: a hibaja nem viheti el a gepsorokat
        log(f"container metrics failed: {type(e).__name__}: {e}", key="vm_query", event="vm.query.failed", level="warning", error=type(e).__name__)
    return snap


def _boot(pts: list[tuple[Any, float | None]], start: int, end: int) -> dict[str, Any] | None:
    """Ujraindulas az ablakban: a legutobbi boot-ido az ablakba esik (vagy az ablakon belul valtozott). -> {at, uptime_min, stopped}
    ('stopped': az utolso minta a regi boot-idovel, ha volt; a ketto kozti res a leallas hossza) vagy None."""
    vals = [(_f(t), x) for t, x in pts if x is not None and _f(t) is not None]
    if not vals:
        return None
    boot = vals[-1][1]
    if not start - STEP_S <= boot <= end:      # a gep az ablak elott indult: nincs ujraindulas
        return None
    before = [t for t, x in vals if boot - x >= BOOT_JITTER_S]
    out: dict[str, Any] = {"at": iso(dt.datetime.fromtimestamp(boot, dt.timezone.utc)), "uptime_min": max(0, int(end - boot) // 60)}
    if before:
        stopped = max(t for t in before if t is not None)
        out["stopped"] = iso(dt.datetime.fromtimestamp(stopped, dt.timezone.utc))
        out["gap_min"] = max(0, int(boot - stopped) // 60)
    return out


def _disk_flag(d: dict[str, Any]) -> bool:
    return d["last"] >= DISK_FULL or (d.get("base") is not None and d["last"] - d["base"] >= DISK_RISE)


def _avg(row: dict[str, Any], fmt: str) -> str:
    return "" if row.get("base") is None else f" (24h avg {fmt.format(row['base'])})"


def flags(m: dict[str, Any]) -> list[str]:
    """Az eltero ertekek rovid, angol leirasa (a promptba es a UI-ra)."""
    out: list[str] = []
    b = m.get("boot")
    if b:
        out.append(f"host rebooted: booted {b['at'][11:16]} UTC ({b['uptime_min']} min before the alert)"
                   + (f", metrics stopped {b['stopped'][11:16]} UTC ({b.get('gap_min', 0)} min before boot)" if b.get("stopped") else ""))
    up = m.get("up") or {}
    if up.get("down_min"):
        out.append(f"host or exporter not answering for {up['down_min']} min")
    d = m.get("disk")
    if d and _disk_flag(d):
        out.append(f"disk {d.get('mount') or '?'} {d['last']:.0f}% full{_avg(d, '{:.0f}%')}")
    c = m.get("cpu")
    if c and (c.get("hot_min", 0) >= HOT_MIN or (c.get("base") is not None and c["last"] - c["base"] >= CPU_RISE)):
        out.append(f"CPU max {c['max']:.0f}%, >= {HOT['cpu']:.0f}% for {c.get('hot_min', 0)} min{_avg(c, '{:.0f}%')}")
    lo = m.get("load")
    if lo and lo.get("hot_min", 0) >= HOT_MIN:
        out.append(f"load {lo['max']:.1f} per core, high for {lo['hot_min']} min{_avg(lo, '{:.1f}')}")
    me = m.get("mem")
    if me and me["max"] >= MEM_MAX:
        out.append(f"memory used max {me['max']:.0f}%{_avg(me, '{:.0f}%')}")
    s = m.get("swap")
    if s and s["max"] >= SWAP_MAX and (s.get("base") is None or s["max"] - s["base"] >= SWAP_RISE):
        out.append(f"swap used max {s['max']:.0f}%{_avg(s, '{:.0f}%')}")
    io = m.get("io")
    if io and io.get("hot_min", 0) >= HOT_MIN:
        out.append(f"disk I/O busy max {io['max']:.0f}% for {io['hot_min']} min{_avg(io, '{:.0f}%')}")
    ne = m.get("neterr")
    if ne and ne["max"] > NETERR:
        out.append(f"network errors max {ne['max']:.1f}/s")
    return out


def describe(snap: dict[str, Any]) -> list[str]:
    """A promptba kerulo sorok (fejlec + gepenkent egy sor)."""
    lines = [f"== Host metrics (node_exporter, the {snap['minutes']} min before {snap['at']}; '24h avg' = the day before):"]
    for h, m in snap["hosts"].items():
        if m.get("flags"):
            lines.append(f"- {h}: ABNORMAL: " + "; ".join(m["flags"]))
            continue
        vals = []
        for key, fmt in (("cpu", "CPU {:.0f}%"), ("load", "load {:.1f}/core"), ("mem", "memory {:.0f}%"), ("swap", "swap {:.0f}%")):
            if key in m:
                vals.append(fmt.format(m[key]["last"]))
        if "disk" in m:
            vals.append(f"fullest disk {m['disk'].get('mount') or '?'} {m['disk']['last']:.0f}%")
        if "io" in m:
            vals.append(f"I/O {m['io']['last']:.0f}%")
        lines.append(f"- {h}: normal ({', '.join(vals) or 'no data'})")
    return lines


def context(job: dict[str, Any], evidence: dict[str, Any] | None, t_to: dt.datetime, get: Callable[..., list] | None = None) -> dict[str, Any] | None:
    """Az incidens metrika-kontextusa -> pillanatkep {at, minutes, hosts, lines, secs} vagy None (kikapcsolva, nincs gep, hiba)."""
    if not enabled() or job.get("metric_context") is False:
        metrics.METRIC_CONTEXT.inc(outcome="off")
        return None
    t0 = time.monotonic()
    try:
        hosts = pick_hosts(job, evidence, node_hosts(t_to, get))
        if not hosts:
            metrics.METRIC_CONTEXT.inc(outcome="no_host")
            return None
        snap = collect(hosts, t_to, int(CFG.get("METRIC_CONTEXT_MIN", 60)), get)
    except (OSError, ValueError, KeyError, TypeError) as e:
        metrics.METRIC_CONTEXT.inc(outcome="error")
        log(f"metric context failed: {type(e).__name__}: {e}", key="vm_query", event="vm.query.failed", level="warning", error=type(e).__name__)
        return None
    snap["lines"] = describe(snap)
    snap["secs"] = round(time.monotonic() - t0, 2)
    metrics.METRIC_CONTEXT.inc(outcome="added")
    return snap
