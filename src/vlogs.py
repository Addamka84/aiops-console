"""VictoriaLogs-kliens (P1/7, az aiops.py szetbontasa): lekerdezes, idosor, beiras, forgalmi statisztikak.
A tesztek a hivasokat itt cserelik (vlogs.vl_query, vlogs.vl_insert...): a hivok mindig 'vlogs.<nev>'-kent hivjak."""
import contextlib
import datetime as dt
import json
import time
import urllib.parse
import urllib.request
from collections.abc import Iterator
from typing import Any

import metrics
from core import CFG, iso, utcnow


@contextlib.contextmanager
def _vl_measured(op: str) -> Iterator[None]:
    """Egy VictoriaLogs-keres merese (aiops_vl_requests_total, aiops_vl_request_duration_seconds); a hibat tovabbadja."""
    t0 = time.monotonic()
    try:
        yield
    except BaseException:
        metrics.VL_REQUESTS.inc(op=op, outcome="error")
        raise
    else:
        metrics.VL_REQUESTS.inc(op=op, outcome="ok")
    finally:
        metrics.VL_DURATION.observe(time.monotonic() - t0, op=op)


def vl_query(q: str, timeout: float | None = None, start: dt.datetime | None = None, end: dt.datetime | None = None,
             max_bytes: int | None = None) -> list[dict[str, Any]]:
    """LogsQL lekerdezes. start/end (datetime): a VictoriaLogs-oldali idokorlat (a lekerdezes szovegetol fuggetlenul is korlatoz);
    max_bytes: a valasz felso merete (tullepeskor ValueError, a valasz nem kerul teljesen a memoriaba)."""
    args = {"query": q}
    if start is not None:
        args["start"] = iso(start)
    if end is not None:
        args["end"] = iso(end)
    req = urllib.request.Request(CFG["VL_URL"] + "/select/logsql/query", data=urllib.parse.urlencode(args).encode())
    with _vl_measured("query"), urllib.request.urlopen(req, timeout=timeout or CFG["VL_TIMEOUT"]) as r:
        raw = r.read() if max_bytes is None else r.read(max_bytes + 1)
    if max_bytes is not None and len(raw) > max_bytes:
        raise ValueError(f"VictoriaLogs response larger than {max_bytes} bytes")
    body = raw.decode("utf-8", "replace")
    return [json.loads(line) for line in body.splitlines() if line.strip()]


PIPELINE_LABEL = {"": "journald/other"}


def vl_stats_range(query: str, t_from: dt.datetime, t_to: dt.datetime, step: str, timeout: float | None = None) -> list[dict[str, Any]]:
    """VictoriaLogs stats_query_range -> [{'metric': {...}, 'values': [[unix_ts, n], ...]}]"""
    data = urllib.parse.urlencode({"query": query, "start": iso(t_from), "end": iso(t_to), "step": step}).encode()
    req = urllib.request.Request(CFG["VL_URL"] + "/select/logsql/stats_query_range", data=data)
    with _vl_measured("query"), urllib.request.urlopen(req, timeout=timeout or CFG["VL_TIMEOUT"]) as r:
        body = json.loads(r.read().decode("utf-8", "replace"))
    if body.get("status") != "success":
        raise ValueError(f"stats_query_range: {str(body)[:200]}")
    return body["data"]["result"]


VOLUME_RANGES = {6: ("5m", 300), 24: ("1h", 3600), 72: ("3h", 10800), 168: ("6h", 21600)}


def log_volume(hours: int, by: str = "pipeline", top: int = 7, now: dt.datetime | None = None) -> dict[str, Any]:
    """Uzenetszam-idosor a VictoriaLogs-bol (a UI grafikonjahoz). -> {step_s, from, to, total, series: [{name, total, points:[n..]}]}
    A pontok az ablak azonos hosszu vedrei (hianyzo vedor = 0); 'by=host' eseten a legnagyobb 'top' sorozat marad, a tobbi 'other'."""
    if hours not in VOLUME_RANGES:
        raise ValueError(f"hours must be one of {sorted(VOLUME_RANGES)}")
    if by not in ("pipeline", "host"):
        raise ValueError("by must be 'pipeline' or 'host'")
    step, step_s = VOLUME_RANGES[hours]
    now = now or utcnow()
    # A VictoriaLogs a vedreket a lepeskoz igazitja (epoch tobbszorosei): az ablakot is igy vegzzuk, a legutolso vedor a folyamatban levo
    t_to = dt.datetime.fromtimestamp((int(now.timestamp()) // step_s + 1) * step_s, dt.timezone.utc)
    t_from = t_to - dt.timedelta(hours=hours)
    res = vl_stats_range(f"* | stats by ({by}) count() as n", t_from, t_to, step)
    t0 = int(t_from.timestamp())
    n_buckets = int(hours * 3600 // step_s)
    series: list[dict[str, Any]] = []
    for r in res:
        name = str(r["metric"].get(by, ""))
        pts = [0] * n_buckets
        for ts, v in r["values"]:
            i = int((int(ts) - t0) // step_s)
            if 0 <= i < n_buckets:
                pts[i] += int(float(v))
        series.append({"name": PIPELINE_LABEL.get(name, name) if by == "pipeline" else (name or "(none)"), "points": pts})
    for s in series:
        s["total"] = sum(s["points"])
    series.sort(key=lambda s: -s["total"])
    if by == "host" and len(series) > top:
        rest = series[top:]
        other = {"name": "other", "points": [sum(col) for col in zip(*[s["points"] for s in rest])]}
        other["total"] = sum(other["points"])
        series = series[:top] + [other]
    return {"hours": hours, "by": by, "step_s": step_s, "from": iso(t_from), "to": iso(t_to),
            "total": sum(s["total"] for s in series), "series": series}


def log_sources(hours: int) -> list[dict[str, Any]]:
    """Mely hosztok es konteneres neveket latni a naplokban (a topologia lefedettsegehez): [{name, kind: host|container, host, source, lines}]."""
    w = f"_time:{int(hours)}h"
    hosts: dict = {}
    for q, field, src in ((f"{w} pipeline:syslog | stats by (host) count() as lines", "host", "syslog"),
                          (f"{w} _HOSTNAME:* | stats by (_HOSTNAME) count() as lines", "_HOSTNAME", "journald"),
                          (f"{w} pipeline:docker | stats by (host) count() as lines", "host", "docker")):
        for r in vl_query(q, timeout=60):
            name = str(r.get(field, "")).strip()
            if name:
                h = hosts.setdefault(name.lower(), {"name": name, "kind": "host", "host": "", "source": [], "lines": 0})
                h["lines"] += int(r.get("lines", 0) or 0)
                if src not in h["source"]:
                    h["source"].append(src)
    out = list(hosts.values())
    for r in vl_query(f"{w} pipeline:docker | stats by (host, appname) count() as lines | sort by (lines desc) | limit 500", timeout=60):
        name = str(r.get("appname", "")).strip()
        if name:
            out.append({"name": name, "kind": "container", "host": str(r.get("host", "")), "source": ["docker"], "lines": int(r.get("lines", 0) or 0)})
    return out


def window_totals(t_from: dt.datetime, t_to: dt.datetime) -> dict[str, int]:
    """Hany naplosor volt az ablakban (forrasonkent): a digest 'mit neztem at' statisztikajahoz."""
    rows = vl_query(f"_time:[{iso(t_from)}, {iso(t_to)}] -pipeline:ai | stats by (pipeline) count() as n")
    out = {}
    for r in rows:
        out[PIPELINE_LABEL.get(r.get("pipeline", ""), r.get("pipeline", ""))] = int(r.get("n", 0))
    return out


def vl_insert(events: list[dict[str, Any]], timeout: float | None = None) -> None:
    """Esemenyek beirasa jsonline-nal (pipeline:ai)."""
    lines = "\n".join(json.dumps(e, ensure_ascii=False) for e in events).encode("utf-8")
    qs = urllib.parse.urlencode({"_stream_fields": "pipeline,kind", "_msg_field": "_msg", "_time_field": "_time"})
    req = urllib.request.Request(CFG["VL_URL"] + "/insert/jsonline?" + qs, data=lines, headers={"Content-Type": "application/stream+json"})
    with _vl_measured("insert"), urllib.request.urlopen(req, timeout=timeout or CFG["VL_TIMEOUT"]) as r:
        r.read()
