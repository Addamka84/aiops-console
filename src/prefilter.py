"""Elofeldolgozas (P1/7, az aiops.py szetbontasa): a naplominta-gyujtes (collect), a zaj-szures es osszegzes (analyze_known,
docker_section, timing), a modell bemenete (build_input), es a 'Miert nem jelent meg?' magyarazat (explain_line).
A tesztek a gyujtest itt cserelik (prefilter.collect)."""
import datetime as dt
import json
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any, NamedTuple

import core
import vlogs
from core import iso, utcnow
from knownrules import UNTIL_FMT

Row = dict[str, Any]                 # egy VictoriaLogs-eredmenysor
Raw = dict[str, list[Row]]           # a collect() kimenete (szakasz -> sorok)


KUMA_APPS = ("uptime-kuma", "kuma")   # az Uptime Kuma kontenernaploja (docker appname) es webhook-esemenyei (appname kuma)


class SourceLine(NamedTuple):
    """A modell bemenetenek egy bizonyitek-sora (naplominta, esemeny, metrika, valtozas), ahogy a modell megkapja, es a gepe(i). Az ok-idezetet
    csak ezekben keressuk (guards.guard_cause): a szakaszcim, a topologia, a hipotezis es az ismert ugyek jegyzete nem bizonyitek."""
    text: str
    hosts: tuple[str, ...] = ()      # ures: a sor gepe nem ismert
    kuma: bool = False               # Uptime Kuma sora: a figyelt gepet a monitor neve adja, nem a 'hosts'


def tag_lines(section: Sequence[str], hosts: Iterable[Iterable[str]]) -> list[SourceLine]:
    """Egy kesz szakasz (fejlec + gepenkent egy sor) bizonyitek-sorai; a fejlec kimarad."""
    return [SourceLine(t, tuple(h)) for t, h in zip(section[1:], hosts)]


def piped_lines(lines: Iterable[str]) -> list[SourceLine]:
    """A 'host | azonosito | ...' alaku, sajat kodbol keszult sorok bizonyitek-sorai; a fejlec es a '(+N more)' sor kimarad."""
    out = []
    for t in lines:
        p = [x.strip() for x in t.split("|", 2)]
        if len(p) == 3 and not t.startswith("=="):
            out.append(SourceLine(t, (p[0],) if p[0] else (), p[1].lower() in KUMA_APPS))
    return out


def cut(s: Any, n: int) -> str:
    s = re.sub(r"\s+", " ", str(s)).strip()
    return s if len(s) <= n else s[:n] + "..."


# A konteneres naplosorok elejen levo idobelyegek (a collapse_nums utan: <N>-<N>-<N> <N>:<N>:<N>.<N> es [<N>-<N>-<N> ...])
TS_PREFIX = re.compile(r"^(?:\[?<N>-<N>-<N>[ T]<N>:<N>:<N>(?:[.,]<N>)?(?:\+<N>:<N>|Z)?\]?\s*)+")


DOCKER_ERR_RX = r'(?i)(error|fatal|panic|exception|traceback|critical|unhealthy|failed|denied|refused|timed out|timeout)'


def strip_ts(msg: Any) -> str:
    m = re.sub(r"\s+", " ", str(msg)).strip()
    return TS_PREFIX.sub("", m) or m


def docker_section(rows: Iterable[Row], max_containers: int = 8, patterns: int = 3, t_to: dt.datetime | None = None) -> list[str]:
    """Konteneronkent osszesites: hibajellegu sorok szama + a leggyakoribb mintak (sok kulonbozo sor = egy problema),
    t_to megadasakor az elso / utolso elofordulas a konteneren belul."""
    groups: dict = {}
    for x in rows:
        try:
            n = int(x.get("hits", 0) or 0)
        except ValueError:
            n = 0
        g = groups.setdefault((x.get("host", ""), x.get("appname", "")), {"total": 0, "pats": [], "first": "", "last": ""})
        g["total"] += n
        g["pats"].append((n, strip_ts(x.get("_msg", ""))))
        f, la = str(x.get("first") or ""), str(x.get("last") or "")
        if f and (not g["first"] or f < g["first"]):
            g["first"] = f
        if la > g["last"]:
            g["last"] = la
    out = []
    for (host, app), g in sorted(groups.items(), key=lambda kv: -kv[1]["total"])[:max_containers]:
        pats = sorted(g["pats"], key=lambda p: -p[0])[:patterns]
        tm = timing(g["first"], g["last"], t_to) if t_to is not None else ""
        out.append(f"{host} | {app} | {g['total']} error-like lines{' (' + tm + ')' if tm else ''} | "
                   + " || ".join(f"{n}x {cut(m, 130)}" for n, m in pats))
    return out


EVENTS_LIMIT = 12


def collect(t_from: dt.datetime, t_to: dt.datetime) -> Raw:
    """A modell bemenetehez szukseges nyers sorok egy idoablakra (VictoriaLogs-lekerdezesek)."""
    w = f"_time:[{iso(t_from)}, {iso(t_to)}]"
    return {
        "a": vlogs.vl_query(f"{w} pipeline:syslog -host:OPNsense* severity:in(notice,warning,err,crit,alert,emerg) | collapse_nums | stats by (host, appname, severity, _msg) count() as hits, min(_time) as first, max(_time) as last | sort by (hits desc) | limit 60"),
        "b": vlogs.vl_query(f"{w} _HOSTNAME:* PRIORITY:in(0,1,2,3,4,5) | collapse_nums | stats by (_HOSTNAME, SYSLOG_IDENTIFIER, PRIORITY, _msg) count() as hits, min(_time) as first, max(_time) as last | sort by (hits desc) | limit 80"),
        # a LEGFRISSEBB esemenyek (a 24 oras ablakban a legregebbiek nem mutatjak a jelenlegi allapotot); a megjelenites idorendben.
        # A riasztas sulyossaga / notify cimkeje: az informacios riasztas (notify: none, severity: info) nem hiba (2026-11-25: a HA
        # szabalyos ujrainditasa 'Repeated crashes, high' lett).
        "c": sorted(vlogs.vl_query(f'{w} appname:in(kuma,alert) | sort by (_time desc) | fields _time, appname, _msg, "commonLabels.severity", "commonLabels.notify" | limit {EVENTS_LIMIT}'),
                    key=lambda x: str(x.get("_time", ""))),
        "e": vlogs.vl_query(f'{w} SYSLOG_IDENTIFIER:kernel "Linux version" | stats by (_HOSTNAME) count() as hits'),
        "d": vlogs.vl_query(f'{w} pipeline:docker _msg:~"{DOCKER_ERR_RX}" | collapse_nums | stats by (host, appname, _msg) count() as hits, min(_time) as first, max(_time) as last | sort by (hits desc) | limit 200'),
    }


COLLECT_SPAN = dt.timedelta(hours=24)   # egy lekerdezes legfeljebb ennyi idot olvas (a VictoriaLogs egyszerre keves lekerdezest futtat)


def collect_days(t_from: dt.datetime, t_to: dt.datetime) -> Raw:
    """collect() hosszabb ablakra: legfeljebb napi darabokban, egymas utan, osszevonva. Egyetlen 7 napos lekerdezes fel percig foglalna
    a log-tarat, es kozben a riasztasi szabalyok kiertekelese 503-at kapna. Naponta a leggyakoribb mintak jonnek at, ezert egy olyan
    minta szama, amely valamelyik napon nem fert be koztuk, kisebb lehet a valodinal."""
    parts: list[Raw] = []
    a = t_from
    while t_to - a > COLLECT_SPAN:
        parts.append(collect(a, a + COLLECT_SPAN - dt.timedelta(seconds=1)))   # a [tol, ig] mindket vege beleszamit
        a += COLLECT_SPAN
    parts.append(collect(a, t_to))
    if len(parts) == 1:
        return parts[0]
    out: Raw = {}
    for sec in parts[0]:
        rows = [x for p in parts for x in p.get(sec, [])]
        if sec == "c":
            out[sec] = sorted(rows, key=lambda x: str(x.get("_time", "")))[-EVENTS_LIMIT:]
        else:
            out[sec] = _sum_rows(rows)[:COLLECT_LIMITS.get(sec)]
    return out


def _sum_rows(rows: list[Row]) -> list[Row]:
    """Az azonos mintak osszevonasa: hits osszeg, legkorabbi first, legkesobbi last; a leggyakoribb elol."""
    merged: dict[tuple, Row] = {}
    for x in rows:
        key = tuple(sorted((k, str(v)) for k, v in x.items() if k not in ("hits", "first", "last")))
        m = merged.get(key)
        if m is None:
            merged[key] = dict(x)
            continue
        m["hits"] = str(int(m.get("hits") or 0) + int(x.get("hits") or 0))
        for k, pick in (("first", min), ("last", max)):
            seen = [str(v) for v in (m.get(k), x.get(k)) if v]
            if seen:
                m[k] = pick(seen)
    return sorted(merged.values(), key=lambda x: -int(x.get("hits") or 0))


def parse_ts(s: Any) -> dt.datetime | None:
    """VictoriaLogs-idobelyeg (RFC3339, nanoszekundummal is) -> naiv UTC datetime vagy None."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", str(s or ""))
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _ago(td: dt.timedelta) -> str:
    m = int(td.total_seconds() // 60)
    return f"{m}m" if m < 120 else f"{m // 60}h"


def timing(first: Any, last: Any, t_to: dt.datetime) -> str:
    """Rovid idoadat a modellnek: mikor fordult elo eloszor / utoljara, az ablak vegehez kepest (a 'tart meg' vs 'elmult' donteshez)."""
    t_end = t_to.replace(tzinfo=None) if getattr(t_to, "tzinfo", None) else t_to
    lt, ft = parse_ts(last), parse_ts(first)
    if lt is None:
        return ""
    last_s = "last <15m before end" if t_end - lt < dt.timedelta(minutes=15) else f"last {_ago(t_end - lt)} before end"
    if ft is None or lt - ft < dt.timedelta(minutes=2):
        return f"single burst, {last_s}"
    return f"over {_ago(lt - ft)}, {last_s}"


# (nyers szakasz, hoszt-mezo, azonosito-mezo): a zajszuro ezekre a sorokra hat
FILTERED_SECTIONS = (("a", "host", "appname"), ("b", "_HOSTNAME", "SYSLOG_IDENTIFIER"), ("d", "host", "appname"))


def row_text(x: Row, hf: str, idf: str) -> str:
    return f"{x.get(hf, '')} | {x.get(idf, '')} | {x.get('_msg', '')}"


def analyze_known(known: Any, raw: Raw, samples: int = 4, kept_top: int = 15) -> dict[str, Any]:
    """Szaraz futas: egy Known-dokumentum hatasa a nyers sorokon (szabalyonkenti talalatok, megmaradt sorok)."""
    noise = [{"index": i, "regex": rx.pattern, "patterns": 0, "lines": 0, "samples": []} for i, rx in enumerate(known.noise)]
    issues = {k["id"]: {"id": k["id"], "patterns": 0, "lines": 0, "samples": []} for k in known.issues}
    snoozed = {s["id"]: {"id": s["id"], "regex": s["regex"], "until": iso(s["until"]), "patterns": 0, "lines": 0, "samples": []}
               for s in known.snoozes}
    kept, total, lines_total = [], 0, 0
    for sec, hf, idf in FILTERED_SECTIONS:
        for x in raw.get(sec, []):
            total += 1
            txt = row_text(x, hf, idf)
            try:
                n = int(x.get("hits", 0) or 0)
            except ValueError:
                n = 0
            lines_total += n
            kind, what = known.classify_idx(txt)
            if kind == "noise":
                s = noise[what]
            elif kind == "snooze":
                s = snoozed[what["id"]]
            elif kind == "known":
                s = issues[what["id"]]
            else:
                kept.append((n, cut(txt, 200)))
                continue
            s["patterns"] += 1
            s["lines"] += n
            if len(s["samples"]) < samples:
                s["samples"].append(cut(txt, 200))
    kept.sort(key=lambda t: -t[0])
    return {
        "rows": total,
        "noise_patterns": sum(s["patterns"] for s in noise),
        "noise_lines": sum(s["lines"] for s in noise),
        "known_patterns": sum(s["patterns"] for s in issues.values()),
        "known_lines": sum(s["lines"] for s in issues.values()),
        "candidate_lines": lines_total,
        "kept_lines": sum(n for n, _ in kept),
        "kept_patterns": len(kept),
        "noise": noise,
        "known": list(issues.values()),
        "snoozed_patterns": sum(s["patterns"] for s in snoozed.values()),
        "snoozed_lines": sum(s["lines"] for s in snoozed.values()),
        "snoozes": list(snoozed.values()),
        "unused_noise": [s["index"] for s in noise if s["patterns"] == 0],
        "kept_top": [{"hits": n, "text": t} for n, t in kept[:kept_top]],
    }


def informational(x: Row) -> bool:
    """Kuma/riasztas esemeny: informacios (notify: none vagy severity: info), nem hiba."""
    return x.get("appname") == "alert" and (str(x.get("commonLabels.notify", "")).lower() == "none"
                                            or str(x.get("commonLabels.severity", "")).lower() == "info")


def severe_event(x: Row) -> bool:
    """Kuma/riasztas esemeny, amely magas sulyossagot alapozhat meg: Kuma 'down', vagy critical/high riasztas (nem informacios, nem
    feloldas). A warning szintu riasztas (pl. HomeAssistantErrors) maga is hibaszamlalas, nem bizonyitja a 'high'-ot."""
    msg = str(x.get("_msg", "")).lower()
    if x.get("appname") == "kuma":
        return "down" in msg
    return (x.get("appname") == "alert" and not informational(x) and not msg.startswith("[resolved]")
            and str(x.get("commonLabels.severity", "")).lower() in ("critical", "high"))


SECTION_CAPS = {"a": 14, "b": 16}          # a build_input szakaszonkenti mintakorlatja (a Docker: 8 kontener x 3 minta)


COLLECT_LIMITS = {"a": 60, "b": 80, "d": 200}   # a collect() lekerdezeseinek 'limit'-je (a leggyakoribb mintak)


DOCKER_CAP = (8, 3)


SYSLOG_LEVELS_IN = ("notice", "warning", "err", "crit", "alert", "emerg")


SOURCES = ("syslog", "journald", "docker")


_SECTION_OF = {"syslog": ("a", "host", "appname"), "journald": ("b", "_HOSTNAME", "SYSLOG_IDENTIFIER"), "docker": ("d", "host", "appname")}


def norm_msg(s: Any) -> str:
    """Az uzenet osszehasonlithato alakja: a szamok <N>, a kontener-idobelyeg-elotag nelkul, kisbetus, szokozok osszevonva
    (a VictoriaLogs collapse_nums kozelitese)."""
    return strip_ts(re.sub(r"\d+", "<N>", str(s or ""))).lower()


def level_gate(source: str, level: Any, msg: Any) -> tuple[bool | None, str]:
    """Atjut-e a sor a modell bemenetenek szint-szuron (collect lekerdezesei). -> (True | False | None, magyarazat)"""
    if source == "docker":
        ok = bool(re.search(DOCKER_ERR_RX, str(msg or "")))
        return ok, ("the message contains an error-like word" if ok else
                    "Docker lines reach the model only if they contain an error-like word (error, failed, timeout, ...)")
    if level is None or str(level).strip() == "":
        return None, "level not given: cannot tell whether the level filter lets it through"
    if source == "syslog":
        lv = str(level).strip().lower()
        lv = {"error": "err", "warn": "warning", "critical": "crit", "emergency": "emerg"}.get(lv, lv)
        ok = lv in SYSLOG_LEVELS_IN
        return ok, (f"syslog level '{lv}' is notice or above" if ok else f"syslog level '{lv}' is below notice: only notice and above reach the model")
    try:
        p = int(str(level).strip())
    except ValueError:
        return None, f"journald PRIORITY must be a number 0-7, got {str(level)[:20]!r}"
    ok = 0 <= p <= 5
    return ok, (f"journald PRIORITY {p} is 5 (notice) or more severe" if ok else f"journald PRIORITY {p} is above 5: only PRIORITY 0-5 reaches the model")


def line_literal(msg: Any) -> str:
    """A leghosszabb szamjegy nelkuli szakasz az uzenetbol (min. 6 jel) a celzott kereseshez, vagy ''."""
    parts = [p.strip(" \t:;,.=[](){}'\"") for p in re.split(r"\S*\d\S*", str(msg or ""))]
    best = max(parts, key=len, default="")
    return best[:120] if len(best) >= 6 else ""


def count_line(source: str, host: str, ident: str, msg: Any, hours: float) -> dict[str, Any] | None:
    """Celzott, csak olvaso kereses: hanyszor szerepel a sor (hoszt + azonosito + a leghosszabb szoszerkezet) az ablakban, barmely szinten.
    -> {'hits', 'first', 'last'} vagy None (nincs mire keresni)."""
    lit = line_literal(strip_ts(msg) if source == "docker" else msg)
    if not lit:
        return None
    _, hf, idf = _SECTION_OF[source]
    q = (f"_time:{int(hours)}h {hf}:={json.dumps(host)} {idf}:={json.dumps(ident)} {json.dumps(lit)}"
         " | stats count() as hits, min(_time) as first, max(_time) as last")
    rows = vlogs.vl_query(q, timeout=20)
    r = rows[0] if rows else {}
    return {"hits": _int(r.get("hits")), "first": r.get("first"), "last": r.get("last"), "phrase": lit}


def explain_line(known: Any, host: Any, ident: Any, msg: Any, source: str = "syslog", level: Any = None, raw: Raw | None = None,
                 now: dt.datetime | None = None, must_keep: Iterable[Any] = (),
                 lookup: Callable[[str, str, str, Any], dict[str, Any] | None] | None = None) -> dict[str, Any]:
    """Egy naplosor utja a napi osszefoglalo / incidens bemenetebe, a termeles sorrendjeben: szint-szuro -> zajszabaly -> snooze ->
    ismert ugy -> szakaszonkenti mintakorlat (raw megadasakor az elo ablak alapjan). Csak olvas. -> dict (steps, verdict, live)"""
    if source not in SOURCES:
        raise ValueError(f"source must be one of {', '.join(SOURCES)}")
    host, ident = str(host or "").strip(), str(ident or "").strip()
    tmpl = re.sub(r"\d+", "<N>", re.sub(r"\s+", " ", str(msg or "")).strip())
    if source == "docker":
        tmpl = strip_ts(tmpl)
    text = f"{host} | {ident} | {tmpl}"
    steps: list[dict[str, Any]] = []
    outcome, summary = None, ""

    ok, why = level_gate(source, level, msg)
    if source == "syslog" and host.lower().startswith("opnsense"):
        ok, why = False, "OPNsense syslog is left out of the model input (firewall logs are handled separately)"
    steps.append({"step": "level", "result": {True: "pass", False: "stop", None: "unknown"}[ok], "detail": why})
    if ok is False:
        outcome, summary = "filtered", why

    noise = [{"index": i, "regex": rx.pattern} for i, rx in enumerate(known.noise) if rx.search(text)]
    steps.append({"step": "noise", "result": "stop" if noise else "pass",
                  "detail": (f"noise rule #{noise[0]['index'] + 1} matches: {noise[0]['regex']}" + (f" (and {len(noise) - 1} more)" if len(noise) > 1 else ""))
                  if noise else "no noise rule matches", "matches": noise[:10]})
    if noise and not outcome:
        outcome, summary = "suppressed", f"removed before the model by noise rule #{noise[0]['index'] + 1}"

    now = now or utcnow().replace(tzinfo=None)
    sn = [{"id": s["id"], "regex": s["regex"], "until": s["until"].strftime(UNTIL_FMT) if s["until"] else "", "active": bool(s["until"] and s["until"] > now)}
          for s in known.snoozes if s["rx"].search(text)]
    act = [s for s in sn if s["active"]]
    steps.append({"step": "snooze", "result": "stop" if act else "pass",
                  "detail": (f"snoozed until {act[0]['until']} ({act[0]['id']})" if act else
                             f"a snooze matches but expired at {sn[0]['until']} ({sn[0]['id']})" if sn else "no active snooze matches"),
                  "matches": sn[:10]})
    if act and not outcome:
        outcome, summary = "snoozed", f"snoozed until {act[0]['until']} ({act[0]['id']})"

    kis = [{"id": k["id"], "note": k["note"]} for k in known.issues if k["match"].search(text)]
    steps.append({"step": "known", "result": "stop" if kis else "pass",
                  "detail": f"known issue '{kis[0]['id']}': the model is told it is acknowledged and its output about it is dropped" if kis else "no known issue matches",
                  "matches": kis[:10]})
    if kis and not outcome:
        outcome, summary = "known", f"known issue '{kis[0]['id']}': acknowledged, not reported"

    nt = norm_msg(tmpl)
    mk = next((x for x in must_keep if norm_msg(x) == nt or (len(nt) >= 12 and nt in norm_msg(x))), None)

    live = None
    if raw is not None:
        live = _explain_live(known, raw, source, host, ident, tmpl)
        if not live["found"] and lookup is not None:
            try:
                c = lookup(source, host, ident, msg)
            except (OSError, ValueError) as e:
                c = None
                live["detail"] += f" (targeted search failed: {type(e).__name__})"
            if c is not None:
                live["logged"] = c
                lim = COLLECT_LIMITS[_SECTION_OF[source][0]]
                if c["hits"] and ok is None:
                    live["detail"] = (f"logged {c['hits']}x in the window, but not among the collected lines: either its level is left out, or it is too rare "
                                      f"(only the {lim} most frequent {source} patterns are collected). Give the level to tell which.")
                elif c["hits"] and ok:
                    live.update(found=True, capped=True, hits=c["hits"], first=c.get("first"), last=c.get("last"),
                                detail=f"logged {c['hits']}x in the window (last {str(c.get('last', ''))[:19]} UTC), but too rare: only the {lim} most frequent "
                                       f"{source} patterns are collected for the model")
                elif c["hits"]:
                    live["detail"] = f"logged {c['hits']}x in the window, at a level the model input leaves out"
                else:
                    live["detail"] = f"not logged in the window with this host, {'container' if source == 'docker' else 'ident'} and phrase ({c['phrase'][:60]!r})"
        if live["found"]:
            steps.append({"step": "volume", "result": "stop" if live["capped"] else "pass", "detail": live["detail"]})
            if live["capped"] and not outcome:
                outcome, summary = "capped", live["detail"]
        else:
            steps.append({"step": "volume", "result": "unknown", "detail": live["detail"]})

    if not outcome:
        if ok is None:
            outcome, summary = "unknown", "no rule removes it; whether it reaches the model depends on its level"
        elif live is not None and not live["found"]:
            outcome, summary = "not_found", "no rule removes it, but it was not among the lines collected for the model in the window"
        else:
            outcome, summary = "reaches_model", "no rule removes it: it reaches the model"
    return {"text": text, "source": source, "steps": steps, "verdict": {"outcome": outcome, "summary": summary},
            "must_keep": mk, "live": live}


def _explain_live(known: Any, raw: Raw, source: str, host: str, ident: str, tmpl: str) -> dict[str, Any]:
    """A sor helye az elo ablak modellnek gyujtott sorai kozott: megvan-e, hanyszor, es atjut-e a szakasz mintakorlatjan."""
    sec, hf, idf = _SECTION_OF[source]
    nt = norm_msg(tmpl)

    def same(x: Row) -> bool:
        if str(x.get(hf, "")).lower() != host.lower() or str(x.get(idf, "")).lower() != ident.lower():
            return False
        rm = norm_msg(x.get("_msg", ""))
        return rm == nt or (len(nt) >= 12 and nt in rm)

    rows = raw.get(sec, []) or []
    kept = [x for x in rows if known.classify_row(row_text(x, hf, idf))[0] == "keep"]
    hit = next((x for x in rows if same(x)), None)
    approx = ""
    if hit is None:
        # a beirt szoveg ritkan pontos (masik eszkoznev, levagott resz): a leghosszabb szoszerkezetet tartalmazo, legtobbszor elofordulo minta
        lit = norm_msg(line_literal(tmpl.replace("<N>", "0")))
        if len(lit) >= 12:
            cands = [x for x in rows if str(x.get(hf, "")).lower() == host.lower() and str(x.get(idf, "")).lower() == ident.lower()
                     and lit in norm_msg(x.get("_msg", ""))]
            if cands:
                hit = max(cands, key=lambda x: _int(x.get("hits")))
                approx = f" (closest collected pattern, the wording differs: {cut(strip_ts(hit.get('_msg', '')), 120)})"
    if hit is None:
        return {"found": False, "detail": "not among the lines collected for the model in the window (other level, other wording, or not logged)"}
    res = _rank_hit(known, kept, source, host, ident, hit, hf, idf)
    if approx:
        res = dict(res, approx=True, pattern=strip_ts(hit.get("_msg", "")), detail=res["detail"] + approx)
    return res


def _rank_hit(known: Any, kept: list[Row], source: str, host: str, ident: str, hit: Row, hf: str, idf: str) -> dict[str, Any]:
    hits = hit.get("hits")
    timing_s = f", first {str(hit.get('first', ''))[:19]}, last {str(hit.get('last', ''))[:19]} UTC" if hit.get("last") else ""
    base = {"found": True, "hits": hits, "first": hit.get("first"), "last": hit.get("last")}
    if hit not in kept:
        return dict(base, capped=False, detail=f"seen {hits}x in the window{timing_s}; removed by the pre-filter (see above)")
    if source == "docker":
        tot: dict = {}
        for x in kept:
            k = (str(x.get(hf, "")).lower(), str(x.get(idf, "")).lower())
            tot[k] = tot.get(k, 0) + _int(x.get("hits"))
        order = sorted(tot, key=lambda k: -tot[k])
        crank = order.index((host.lower(), ident.lower())) + 1
        pats = sorted((x for x in kept if (str(x.get(hf, "")).lower(), str(x.get(idf, "")).lower()) == (host.lower(), ident.lower())),
                      key=lambda x: -_int(x.get("hits")))
        prank = next(i for i, x in enumerate(pats) if x is hit) + 1
        mc, mp = DOCKER_CAP
        if crank > mc:
            return dict(base, capped=True, rank=crank, cap=mc, detail=f"seen {hits}x{timing_s}, but its container ranks {crank} by error-like lines: only the top {mc} containers reach the model")
        if prank > mp:
            return dict(base, capped=False, rank=prank, cap=mp, detail=f"seen {hits}x{timing_s}; the container is shown, but this pattern ranks {prank}: only the top {mp} patterns are quoted (it still counts in the container total)")
        return dict(base, capped=False, rank=prank, cap=mp, detail=f"seen {hits}x{timing_s}; reaches the model (container rank {crank}, pattern rank {prank})")
    rank = next(i for i, x in enumerate(kept) if x is hit) + 1
    cap = SECTION_CAPS[_SECTION_OF[source][0]]
    if rank > cap:
        return dict(base, capped=True, rank=rank, cap=cap, detail=f"seen {hits}x{timing_s}, but it ranks {rank} by count among the kept {source} patterns: only the top {cap} reach the model")
    return dict(base, capped=False, rank=rank, cap=cap, detail=f"seen {hits}x{timing_s}; reaches the model (rank {rank} of the top {cap})")


def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def build_input(known: Any, t_from: dt.datetime, t_to: dt.datetime, extra_lines: list[str] | None = None, raw: Raw | None = None,
                lines: list[SourceLine] | None = None) -> str:
    """A modell bemenete egy idoablakra (a build-cases.ps1 megfeleloje). lines: ha meg van adva, ide kerulnek a szakaszok bizonyitek-sorai
    (az extra_lines sorait a hivo adja hozza, mert o tudja, melyik mibol keszult)."""
    raw = raw or collect(t_from, t_to)
    a, b, c, e, d = raw["a"], raw["b"], raw["c"], raw["e"], raw["d"]

    supp_patterns = 0
    supp_lines = 0
    known_hit: dict[Any, Any] = {}

    def filt(rows: Iterable[Row], hf: str, idf: str) -> list[Row]:
        nonlocal supp_patterns, supp_lines
        keep = []
        for x in rows:
            txt = f"{x.get(hf, '')} | {x.get(idf, '')} | {x.get('_msg', '')}"
            kind, ki = known.classify_row(txt)
            if kind == "noise":
                supp_patterns += 1
                try:
                    supp_lines += int(x.get("hits", 0))
                except ValueError:
                    pass
            elif kind == "known":
                known_hit[ki["id"]] = ki["note"]
            else:
                keep.append(x)
        return keep

    a = filt(a, "host", "appname")[:14]
    b = filt(b, "_HOSTNAME", "SYSLOG_IDENTIFIER")[:16]
    d = filt(d, "host", "appname")
    out = [f"WINDOW: {iso(t_from)} .. {iso(t_to)} (UTC)"]
    # A Docker-szakasz ELOL van: a leggyakrabban ott van az aktualis, ismetlodo hiba (a modell az elejen levo szakaszokra jobban figyel)
    out.append("== Docker containers, error-like log lines (per container: total, top message patterns):")
    src: list[SourceLine] = []

    def add(text: str, host: Any, kuma: bool = False) -> None:
        out.append(text)
        src.append(SourceLine(text, (str(host),) if host else (), kuma))
    docker = docker_section(d, t_to=t_to)
    out.extend(docker)
    src.extend(piped_lines(docker))

    def tm(x: Row) -> str:
        s = timing(x.get("first"), x.get("last"), t_to)
        return f" ({s})" if s else ""
    out.append("== Syslog sources (HA, NAS, APs), notice+ (message pattern, count, timing):")
    for x in a:
        add(f"{x.get('host')} | {x.get('appname')} | {x.get('severity')} | {x.get('hits')}x{tm(x)} | {cut(x.get('_msg', ''), 160)}", x.get("host"))
    out.append("== Journald hosts, PRIORITY<=5:")
    for x in b:
        add(f"{x.get('_HOSTNAME')} | {x.get('SYSLOG_IDENTIFIER')} | {x.get('hits')}x{tm(x)} | {cut(x.get('_msg', ''), 160)}", x.get("_HOSTNAME"))
    out.append("== Kuma and alert events:")
    for x in c:
        tag = "[informational] " if informational(x) else ""
        add(f"{str(x.get('_time', ''))[:19]} | {x.get('appname')} | {tag}{cut(x.get('_msg', ''), 140)}", None, str(x.get("appname", "")).lower() in KUMA_APPS)
    out.append("== Kernel boots (reboots):")
    for x in e:
        add(f"{x.get('_HOSTNAME')}: {x.get('hits')}x", x.get("_HOSTNAME"))
    out.append(f"== Pre-filter: {supp_patterns} known-harmless message patterns ({supp_lines} lines) were removed.")
    if known_hit:
        out.append("== Known issues present (already acknowledged, do NOT report):")
        for note in known_hit.values():
            out.append(f"- {note}")
    topo = core.TOPOLOGY
    if topo:
        # Az eszkozok, amelyekrol szo van: eloszor a riasztas / kiegeszito sorok, aztan a megtartott naplosorok hosztjai es azonositoi
        texts = list(extra_lines or [])
        texts += [f"{x.get('host', '')} {x.get('appname', '')}" for x in d[:30]] + [f"{x.get('host', '')} {x.get('appname', '')}" for x in a]
        texts += [f"{x.get('_HOSTNAME', '')} {x.get('SYSLOG_IDENTIFIER', '')}" for x in b] + [str(x.get("_msg", "")) for x in c]
        out.extend(topo.section(topo.match(texts, limit=8)))
    if extra_lines:
        out.extend(extra_lines)
    if lines is not None:
        lines.extend(src)
    return "\n".join(out) + "\n"
