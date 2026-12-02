"""LogsQL-segedek a szabalyokhoz (es az atmeneti idoszakban a detektorokhoz): szuro-ellenorzes, csoport-szukites, bizonyitek-sorok, visszateszt.

A 'detectors' motor kivezetesekor (szabalykezelesi terv, 6-7. lepes) ide kerultek a detektor-modulbol, hogy a 'count' szabalyok bizonyiteka,
a Supervisor szabalyvazlatainak visszateszje es a szabaly-ellenorzes ne fuggjon a detektor-motortol.
"""
import datetime as dt
import re
from collections.abc import Iterable, Mapping
from typing import Any

import prefilter
import core
import vlogs

FIELD_RX = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,39}$")


def check_query(q: Any) -> str | None:
    """A szuro ellenorzese (NEM fut le): csak szuro, csovek nelkul. -> hibauzenet vagy None."""
    if not isinstance(q, str) or not q.strip():
        return "query must be a non-empty LogsQL filter"
    if len(q) > 300:
        return "query is at most 300 characters"
    if "\n" in q or "\r" in q:
        return "query must be a single line"
    # A "..." szovegek (pl. regex: (ERROR|CRITICAL) \\() belsejeben a cso, a zarojel es a pontosvesszo megengedett: a szerkezetet a kivagott szovegen nezzuk
    bare = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)
    if '"' in bare.replace('""', ""):
        return "unbalanced quotes in the query"
    if "'" in bare or "`" in bare:   # a LogsQL a '...' es a `...` szoveget is idezojelnek ismeri: egy ilyen mogott a "bare" ellenorzes nem latna a csovet
        return "single quotes and backticks are not allowed outside double-quoted text"
    if "|" in bare:
        return "query must be a filter only (no pipes outside quotes: the grouping and counting are added by the rule)"
    if ";" in bare:
        return "query must not contain ';' outside quotes"
    if re.search(r"(^|[\s(])_time\s*:", bare):
        return "do not use _time in the query: the window setting does that"
    if not parens_ok(bare):
        return "unbalanced parentheses in the query (a ')' may not close more than was opened: the query is wrapped in its own parentheses)"
    return None


def parens_ok(bare: str) -> bool:
    """A zarojelek sorrendben is egyensulyban vannak (a melyseg sosem negativ). Kulonben pl. 'x) OR (y' kilepne a burkolo zarojelbol, es az
    'OR' ag az idoablakon KIVUL keresne (audit M1). A szovegeket ("...") a hivo mar kivagta."""
    depth = 0
    for ch in bare:
        depth += 1 if ch == "(" else -1 if ch == ")" else 0
        if depth < 0:
            return False
    return depth == 0


def esc(v: Any) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"')


def group_filter(group: Mapping[str, Any] | None) -> str:
    """{"host": "a", "appname": "b"} -> host:"a" appname:"b" (a lekerdezesbe szurt ertekek escape-elve)."""
    return " ".join(f'{k}:"{esc(v)}"' for k, v in (group or {}).items() if FIELD_RX.match(k))


def evidence_rows(query: str, group: Mapping[str, Any] | None, t_from: dt.datetime, t_to: dt.datetime, limit: int = 8) -> list[dict[str, Any]]:
    """A szuro (csoportra szukitett) sorai az ablakban: [{host, ident, msg, hits}], a leggyakoribb sablonok elol."""
    gf = group_filter(group)
    q = (f"_time:[{core.iso(t_from)}, {core.iso(t_to)}] ({query}) {gf} | collapse_nums | "
         f"stats by (host, appname, _HOSTNAME, SYSLOG_IDENTIFIER, _msg) count() as hits | sort by (hits desc) | limit {int(limit)}")
    out = []
    for r in vlogs.vl_query(q, timeout=60):
        try:
            n = int(r.get("hits", 0) or 0)
        except ValueError:
            n = 0
        out.append({"host": r.get("host") or r.get("_HOSTNAME") or "", "ident": r.get("appname") or r.get("SYSLOG_IDENTIFIER") or "",
                    "msg": str(r.get("_msg", "")), "hits": n})
    return out


def stats_query(query: str, group_by: Iterable[str], window_filter: str) -> str:
    by = f"by ({', '.join(group_by)}) " if group_by else ""
    return f"{window_filter} ({query}) | stats {by}count() as hits".strip()


def backtest(spec: Mapping[str, Any], hours: float, now: dt.datetime | None = None) -> dict[str, Any]:
    """Egy szuro hatasa a mult `hours` orajara (nem atfedo `window_min` perces vedrek; az elo kiertekeles csuszo ablak, ez kozelito).
    spec: {query, mode (count|absent), threshold, window_min, cooldown_min, group_by}.
    -> {"hours", "window_min", "events": [{time, group, hits, fires}], "firings": n, "total": n, "samples": [{msg, hits}], "buckets"}"""
    d: dict[str, Any] = {"mode": "count", "threshold": 1, "window_min": 60, "cooldown_min": 1440, "group_by": []}
    d.update(spec)
    err = check_query(d["query"])
    if err:
        raise ValueError(err)
    now = now or core.utcnow()
    t_to = now
    t_from = now - dt.timedelta(hours=hours)
    step = f"{d['window_min']}m"
    step_s = d["window_min"] * 60
    res = vlogs.vl_stats_range(stats_query(d["query"], d["group_by"], ""), t_from, t_to, step, timeout=90)
    series: dict[tuple, dict[int, int]] = {}   # (csoport-kulcs) -> {bucket_ts: hits}
    for s in res:
        key = tuple(str(s["metric"].get(k, "")) for k in d["group_by"])
        for ts, v in s["values"]:
            series.setdefault(key, {})[int(ts)] = series.get(key, {}).get(int(ts), 0) + int(float(v))
    first_ts = int(t_from.timestamp()) // step_s * step_s
    last_ts = int(t_to.timestamp()) // step_s * step_s
    all_buckets = list(range(first_ts, last_ts, step_s))  # a folyamatban levo (utolso) vedrot kihagyjuk
    cool = d["cooldown_min"] * 60
    events: list[dict[str, Any]] = []
    total = 0
    if d["mode"] == "absent":
        have = {ts for s in series.values() for ts in s}
        total = sum(s_v for s in series.values() for s_v in s.values())
        last_fire = None
        first_data = min(have) if have else None   # az elso adatot megelozo vedrek nem 'elhallgatas' (akkor meg nem volt mit figyelni)
        for ts in all_buckets:
            if ts in have or first_data is None or ts < first_data:
                continue
            fires = last_fire is None or ts - last_fire >= cool
            if fires:
                last_fire = ts
            events.append({"time": core.iso(dt.datetime.fromtimestamp(ts, dt.timezone.utc)), "group": {}, "hits": 0, "fires": fires})
        if total == 0 and not have:
            events = []  # ha az egesz idoszakban semmi sem egyezik, az nem 'elhallgatas', hanem rossz szuro: az osszefoglalo jelzi
    else:
        last_by: dict[tuple, int] = {}
        for key, pts in series.items():
            total += sum(pts.values())
            group = dict(zip(d["group_by"], key))
            for ts in sorted(pts):
                if ts >= last_ts or pts[ts] < d["threshold"]:
                    continue
                fires = key not in last_by or ts - last_by[key] >= cool
                if fires:
                    last_by[key] = ts
                events.append({"time": core.iso(dt.datetime.fromtimestamp(ts, dt.timezone.utc)), "group": group, "hits": pts[ts], "fires": fires})
        events.sort(key=lambda e: e["time"])
    samples = []
    try:
        for r in vlogs.vl_query(f"_time:{int(hours)}h ({d['query']}) | collapse_nums | stats by (_msg) count() as hits | sort by (hits desc) | limit 5", timeout=60):
            samples.append({"msg": prefilter.cut(str(r.get("_msg", "")), 240), "hits": int(r.get("hits", 0) or 0)})
    except (OSError, ValueError):
        pass
    return {"hours": hours, "window_min": d["window_min"], "mode": d["mode"], "buckets": len(all_buckets), "total": total,
            "firings": sum(1 for e in events if e["fires"]), "events": events[-60:], "events_total": len(events), "samples": samples,
            "no_match": (d["mode"] == "count" and total == 0) or (d["mode"] == "absent" and not any(series.values()))}
