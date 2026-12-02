"""Ujdonsag- es gyakorisag-ugras eszleles a naplokon (kod, nem modell).

Minden naplosor sablonna alakul (a szamok <N>-re vonva, mint a modell bemenetenel), es a tar (store.py, nov_* tablak)
megjegyzi, melyik sablont mikor latta eloszor/utoljara es mennyiszer. Ket leletet ad:
  * "new":   olyan sablon, amit eddig sosem latott (a zajlista / snooze / ismert ugyek erre is hatnak);
  * "spike": a sablon gyakorisaga a sajat atlaganak sokszorosa (NOVELTY_SPIKE_FACTOR, es legalabb NOVELTY_SPIKE_MIN sor/ablak).
Jelentes modban fut: a leletek a Status oldalon es a napi osszefoglalo bemenetenek egy szakaszaban jelennek meg, ertesites nincs.

Menet: az elso inditaskor az alapvonalat a tarolt naplokbol toltjuk fel (NOVELTY_BACKFILL_DAYS, 12 oras darabokban, hogy az elso
napon ne legyen hamis "uj"); ha ez nem megy, NOVELTY_LEARN_HOURS ideig tanul lelet nelkul. Utana minden NOVELTY_INTERVAL_MIN
percben egy osszefuggo, atfedes nelkuli ablakot dolgoz fel (a darabok vegei egymasba illenek, igy a szamlalas pontos).
"""
import datetime as dt
import hashlib
import re
from collections.abc import Callable, Iterable
from typing import Any

import prefilter
import core
import vlogs
import lifecycle

Row = dict[str, Any]                                   # minta / lelet (source, host, ident, level, tmpl, hits, ...)
Source = tuple[str, str, str, str, str | None]          # (forras, szuro, hoszt-mezo, azonosito-mezo, szint-mezo)

# (forras, szuro, hoszt-mezo, azonosito-mezo, szint-mezo)  - a collect() forrasaival egyezo szurok (az OPNsense zajos)
SOURCES = (
    ("syslog", "pipeline:syslog -host:OPNsense*", "host", "appname", "severity"),
    ("journald", "_HOSTNAME:*", "_HOSTNAME", "SYSLOG_IDENTIFIER", "PRIORITY"),
    ("docker", "pipeline:docker", "host", "appname", None),
)
LEVEL_NAMES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
SEVERE_LEVELS = ("emerg", "alert", "crit", "err", "error", "warning")   # a level_rank <= SEVERE_RANK szintek nevei
LIVE_LIMIT = 3000        # sablon / forras / ablak
BACKFILL_LIMIT = 20000   # sablon / forras / 12 oras darab
BACKFILL_CHUNK_H = 12
MAX_WINDOW_H = 6         # leallas utani felzarkozas: egy kor legfeljebb ennyi oranyi naplot dolgoz fel
MAX_NEW_PER_SCAN = 25
SPIKE_COOLDOWN_H = 6
MIN_TRACK_MIN = 360      # ennyi ideje kovetett minta utan szamit a "sajat atlag"
VL_OFFSET_S = 60         # a VictoriaLogs a legutobbi ~30 mp-et meg nem mutatja
RETAIN_PATTERNS_DAYS = 60
RETAIN_FINDINGS_DAYS = 30
MAX_BACKFILL_FAILS = 5

# Zajcsokkentes (2026-11-30, docs/aiops-ujminta-zaj-javaslat.md; a 4 napos elo mintan ~124 -> ~35-40 lelet/nap):
SEVERE_RANK = 4          # level_rank <= 4: warning vagy sulyosabb (err, error, crit, ...): mindig egyenkent, azonnal jelentjuk
INFO_MIN_HITS = 2        # az info/notice szintu uj minta csak ennyi elofordulastol lelet (az egyszeri sor csak tanulodik)
ROLLUP_OVER = 5          # ha egy forrasbol (source+ident) egy ablakban ennel tobb uj info-minta jon: egy osszesito lelet
ROLLUP_EXAMPLES = 3
MAX_FINDINGS = 5000      # a lelet-tar plafonja (elobb a lezart, aztan az info-leletek esnek ki)
INFO_AUTO_DISMISS_DAYS = 7
# Python-traceback keretsorok: a syslog a stack trace minden sorat kulon uzenetkent hozza; ezek mintakent tanulodnak, de leletet
# nem adnak (a hibat jelzo fejsor, pl. "ERROR (MainThread) [komponens] ...", tovabbra is lelet).
TRACEBACK_RX = re.compile(r"^\s*(File \"[^\"]*\", line <N>|Traceback \(most recent call last\)|During handling of the above exception"
                          r"|The above exception was the direct cause)")

NORM_VERSION = 3        # a sablonkepzes verzioja: valtozasakor a tarolt mintak egyszer ujrakulcsolodnak (_migrate)
MAX_PATTERNS = 250000

# A VictoriaLogs collapse_nums csak a szamokat vonja ossze; a hexa azonositok (konteneres veth-nevek, rovid hash-ek) es a "56AM"
# tipusu idok szetszorodnanak, es minden ujrainditas "uj" mintakat szulne.
_VETH_RX = re.compile(r"\bveth[0-9a-f]{6,}")
_ID_RX = re.compile(r"(?<![\w<])(?:[0-9a-f]|<N>){7,}(?![\w>])")
_AMPM_RX = re.compile(r"\b\d+(AM|PM)\b")
_ANSI_RX = re.compile(r"\x1b?\[(?:<N>|\d+)(?:;(?:<N>|\d+))*m")           # szinkodok (a szamok mar <N>-re vonva lehetnek; az ESC lehet lathatatlan)
_BAR_RX = re.compile(r"\[[=>\- ]{5,}\]")                                  # elorehaladas-jelzo: [=====>    ]
_DECIMAL_RX = re.compile(r"(?<=<N>)\.\d+")                               # a collapse_nums utan maradt tizedes: <N>.67kB
_NODE_RX = re.compile(r"(@<N>:)[0-9a-f]{1,3}(?=•)")                     # Matter csomopont/vegpont-azonosito: @<N>:1a•


def normalize(tmpl: str) -> str:
    """A VictoriaLogs-sablon tovabbi egyszerusitese: szinkodok, elorehaladas-jelzok es tizedesek eltavolitasa/osszevonasa,
    veth<ID>, hexa azonositok -> <ID>, <szam>AM/PM -> <N>AM/PM."""
    t = tmpl.lstrip("﻿")
    t = _ANSI_RX.sub("", t)
    t = _BAR_RX.sub("[<BAR>]", t)
    t = _DECIMAL_RX.sub("", t)
    t = _NODE_RX.sub(r"\1<ID>", t)
    t = _VETH_RX.sub("veth<ID>", t)
    # azonosito csak akkor, ha szamjegyet (vagy <N>-t) tartalmaz: igy az "added", "decade" tipusu szavak nem esnek ide
    t = _ID_RX.sub(lambda m: "<ID>" if re.search(r"\d|<N>", m.group(0)) else m.group(0), t)
    return _AMPM_RX.sub(r"<N>\1", t)


STATE: dict[str, Any] = {"mode": "off", "last_scan": None, "next_from": None, "backfill": "", "error": "", "truncated": [],
         "learning_until": "", "last_new": 0, "last_spikes": 0}


def _utc(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def level_rank(level: Any) -> int:
    return LEVEL_NAMES.index(level) if level in LEVEL_NAMES else (4 if level == "error" else 6)


def _level(src: str, raw: Any, tmpl: str) -> str:
    if src == "docker":
        return "error" if re.search(prefilter.DOCKER_ERR_RX, tmpl) else "info"
    if src == "journald":
        try:
            return LEVEL_NAMES[int(raw)]
        except (TypeError, ValueError, IndexError):
            return "info"
    return (raw or "info").lower()


def _fetch(src: Source, t_from: dt.datetime, t_to: dt.datetime, limit: int, with_times: bool,
           timeout: float) -> tuple[list[Row], bool]:
    name, flt, hf, idf, lf = src
    by = ", ".join([hf, idf] + ([lf] if lf else []) + ["_msg"])
    agg = "count() as hits" + (", min(_time) as first, max(_time) as last" if with_times else "")
    q = (f"_time:[{core.iso(t_from)}, {core.iso(t_to)}) {flt} | collapse_nums | stats by ({by}) {agg} "
         f"| sort by (hits desc) | limit {limit}")
    rows = vlogs.vl_query(q, timeout=timeout)
    out = []
    for r in rows:
        try:
            hits = int(r.get("hits", 0) or 0)
        except ValueError:
            continue
        tmpl = normalize(prefilter.cut(str(r.get("_msg", "")), 400))
        if hits <= 0 or not tmpl.strip():
            continue
        out.append({"source": name, "host": str(r.get(hf, "")), "ident": str(r.get(idf, "")),
                    "level": _level(name, r.get(lf) if lf else "", tmpl), "tmpl": tmpl, "hits": hits,
                    "first": str(r.get("first", ""))[:19] + "Z" if r.get("first") else "",
                    "last": str(r.get("last", ""))[:19] + "Z" if r.get("last") else ""})
    return out, len(rows) >= limit


def _key(r: Row) -> str:
    return hashlib.sha1(f"{r['source']}|{r['ident']}|{r['tmpl']}".encode("utf-8", "replace")).hexdigest()[:20]


def _merge(rows: Iterable[Row]) -> dict[str, Row]:
    """Azonos kulcs (ugyanaz a sablon tobb hoszton) osszevonasa."""
    out: dict = {}
    for r in rows:
        k = _key(r)
        if k in out:
            out[k]["hits"] += r["hits"]
            out[k]["first"] = min(x for x in (out[k]["first"], r["first"]) if x) if (out[k]["first"] or r["first"]) else ""
            out[k]["last"] = max(out[k]["last"], r["last"])
        else:
            out[k] = dict(r)
    return out


def _is_reportable(known: Any, r: Row, now: dt.datetime) -> bool:
    kind, _ = known.classify_idx(f"{r['host']} | {r['ident']} | {r['tmpl']}")  # a snooze-lejaratot maga szamolja
    return kind == "keep"


def _migrate(store: Any) -> None:
    """Ha a sablonkepzes valtozott (NORM_VERSION), a tarolt mintak sablonjat ugyanugy egyszerusiti es ujrakulcsolja, hogy a valtozas
    ne dobjon fel ujra minden erintett mintat 'ujkent'. Egyszeri; hiba eseten a kovetkezo kor ujraprobalja."""
    if str(store.nov_meta("norm", "1")) == str(NORM_VERSION):
        return
    before, after = store.nov_rekey(lambda r: (_key(dict(r, tmpl=normalize(r["tmpl"]))), normalize(r["tmpl"])))
    store.nov_set_meta("norm", NORM_VERSION)
    core.log(f"novelty: template version v{NORM_VERSION}, {before} patterns -> {after}", event="novelty.rekey", before=before, after=after)


# ---------------------------------------------------------------- alapvonal feltoltese (elozmenybol)

def _backfill_chunk(store: Any, now: dt.datetime) -> None:
    start = _utc(store.nov_meta("bf_start"))
    nxt = _utc(store.nov_meta("bf_next"))
    end = _utc(store.nov_meta("bf_end"))
    stop = min(nxt + dt.timedelta(hours=BACKFILL_CHUNK_H), end)
    rows, trunc = [], []
    for src in SOURCES:
        got, t = _fetch(src, nxt, stop, BACKFILL_LIMIT, True, 180)
        rows.extend(got)
        if t:
            trunc.append(src[0])
    ups = []
    for k, r in _merge(rows).items():
        ups.append({"key": k, "source": r["source"], "host": r["host"], "ident": r["ident"], "level": r["level"], "tmpl": r["tmpl"],
                    "first_seen": r["first"] or core.iso(nxt), "last_seen": r["last"] or core.iso(stop), "total": r["hits"],
                    "since": core.iso(start), "last_spike": ""})
    if ups:
        store.nov_upsert(ups)
    if trunc:
        STATE["truncated"] = sorted(set(STATE["truncated"]) | set(trunc))
    store.nov_set_meta("bf_fails", 0)
    if stop >= end:
        store.nov_set_meta("backfill", "done")
        STATE["backfill"] = "done"
        core.log(f"novelty: baseline ready ({store.nov_counts()['patterns']} patterns)", event="novelty.baseline.ready")
    else:
        store.nov_set_meta("bf_next", core.iso(stop))


def _backfill_failed(store: Any, now: dt.datetime) -> None:
    fails = int(store.nov_meta("bf_fails", "0") or 0) + 1
    store.nov_set_meta("bf_fails", fails)
    if fails >= MAX_BACKFILL_FAILS:
        until = now + dt.timedelta(hours=core.CFG["NOVELTY_LEARN_HOURS"])
        store.nov_set_meta("backfill", "failed")
        store.nov_set_meta("learn_until", core.iso(until))
        STATE["backfill"] = "failed"
        core.log("novelty: the backfill failed, a learning period starts", event="novelty.backfill.failed", level="warning")


# ---------------------------------------------------------------- elo feldolgozas

def is_summary(finding: Row) -> bool:
    """Osszesito lelet (nem egy konkret minta): ebbol nem keszulhet detektor vagy zajszabaly."""
    k = str(finding.get("key", ""))
    return k == "many" or k.startswith("rollup:")


def reportable_new(new_c: Iterable[Row]) -> list[Row]:
    """Az uj mintakbol a lelet-jeloltek (lasd a zajcsokkentes allandoit):
    1. a traceback-keretsorok kiesnek; 2. az info/notice szintu egyszeri sor kiesik (INFO_MIN_HITS);
    3. ha egy forrasbol ROLLUP_OVER-nel tobb info-minta maradt, helyettuk egy osszesito 'rollup:' lelet jon (peldakkal).
    A warning vagy sulyosabb mintak (a traceback kivetelevel) mind egyenkent maradnak."""
    out: list = []
    info_by_src: dict = {}
    for r in new_c:
        if TRACEBACK_RX.match(r["tmpl"]):
            continue
        if level_rank(r["level"]) <= SEVERE_RANK:
            out.append(r)
        elif r["hits"] >= INFO_MIN_HITS:
            info_by_src.setdefault((r["source"], r["ident"]), []).append(r)
    for (source, ident), rs in info_by_src.items():
        if len(rs) <= ROLLUP_OVER:
            out.extend(rs)
            continue
        rs.sort(key=lambda r: -r["hits"])
        hosts = sorted({r["host"] for r in rs})
        ex = " || ".join(prefilter.cut(r["tmpl"], 110) for r in rs[:ROLLUP_EXAMPLES])
        out.append({"key": "rollup:" + hashlib.sha1(f"{source}|{ident}".encode("utf-8", "replace")).hexdigest()[:16],
                    "source": source, "host": hosts[0] if len(hosts) == 1 else "(several)", "ident": ident, "level": "info",
                    "tmpl": prefilter.cut(f"{len(rs)} new info patterns from this source in one scan window, e.g.: {ex}", 400),
                    "hits": sum(r["hits"] for r in rs)})
    return out


def _process(store: Any, known: Any, rows: Iterable[Row], t_from: dt.datetime, t_to: dt.datetime, now: dt.datetime,
             learning: bool) -> None:
    keyed = _merge(rows)
    existing = store.nov_patterns(keyed.keys())
    win_min = max(1.0, (t_to - t_from).total_seconds() / 60)
    ups, new_c, spikes = [], [], []
    for k, r in keyed.items():
        ex = existing.get(k)
        row = {"key": k, "source": r["source"], "host": r["host"], "ident": r["ident"], "level": r["level"], "tmpl": r["tmpl"],
               "first_seen": core.iso(t_from), "last_seen": core.iso(t_to), "total": r["hits"], "since": core.iso(t_from),
               "last_spike": ""}
        if ex is None:
            if not learning and _is_reportable(known, r, now):
                new_c.append(r | {"key": k})
        else:
            mins = (t_from - _utc(ex["since"])).total_seconds() / 60
            if mins >= MIN_TRACK_MIN and r["hits"] >= core.CFG["NOVELTY_SPIKE_MIN"]:
                mean = ex["total"] / mins  # sor / perc, az aktualis ablak elott
                if (r["hits"] / win_min >= core.CFG["NOVELTY_SPIKE_FACTOR"] * max(mean, 0.005)
                        and (not ex["last_spike"] or _utc(ex["last_spike"]) + dt.timedelta(hours=SPIKE_COOLDOWN_H) <= now)
                        and _is_reportable(known, r, now)):
                    spikes.append(r | {"key": k, "baseline": round(mean * win_min, 1)})
                    row["last_spike"] = core.iso(now)
        ups.append(row)
    if ups:
        store.nov_upsert(ups)
    ts = core.iso(now)
    items = []
    new_c = reportable_new(new_c)
    new_c.sort(key=lambda r: (level_rank(r["level"]), -r["hits"]))
    for r in new_c[:MAX_NEW_PER_SCAN]:
        items.append({"ts": ts, "kind": "new", "key": r["key"], "source": r["source"], "host": r["host"], "ident": r["ident"],
                      "level": r["level"], "tmpl": r["tmpl"], "hits": r["hits"], "baseline": 0})
    if len(new_c) > MAX_NEW_PER_SCAN:
        more = len(new_c) - MAX_NEW_PER_SCAN
        items.append({"ts": ts, "kind": "new", "key": "many", "source": "-", "host": "-", "ident": "(many)", "level": "info",
                      "tmpl": f"{more} more new patterns in this scan window (cap {MAX_NEW_PER_SCAN}; many different messages at once)",
                      "hits": more, "baseline": 0})
    for r in sorted(spikes, key=lambda r: -r["hits"])[:MAX_NEW_PER_SCAN]:
        items.append({"ts": ts, "kind": "spike", "key": r["key"], "source": r["source"], "host": r["host"], "ident": r["ident"],
                      "level": r["level"], "tmpl": r["tmpl"], "hits": r["hits"], "baseline": r["baseline"]})
    if items:
        store.nov_add_findings(items)
    STATE["last_new"], STATE["last_spikes"] = len(new_c), len(spikes)


def _scan(store: Any, known: Any, now: dt.datetime) -> None:
    nf = _utc(store.nov_meta("next_from"))
    due = (now - dt.timedelta(seconds=VL_OFFSET_S)).replace(microsecond=0)
    if (due - nf).total_seconds() < core.CFG["NOVELTY_INTERVAL_MIN"] * 60:
        return
    to = min(due, nf + dt.timedelta(hours=MAX_WINDOW_H))
    rows, trunc = [], []
    for src in SOURCES:
        got, t = _fetch(src, nf, to, LIVE_LIMIT, False, 90)
        rows.extend(got)
        if t:
            trunc.append(src[0])
    lu = store.nov_meta("learn_until")
    learning = bool(lu) and now < _utc(lu)
    _process(store, known, rows, nf, to, now, learning)
    store.nov_set_meta("next_from", core.iso(to))
    STATE["truncated"] = trunc
    STATE["last_scan"] = core.iso(now)
    store.nov_prune(core.iso(now - dt.timedelta(days=RETAIN_PATTERNS_DAYS)), MAX_PATTERNS,
                    core.iso(now - dt.timedelta(days=RETAIN_FINDINGS_DAYS)), MAX_FINDINGS)
    store.nov_autodismiss(core.iso(now - dt.timedelta(days=INFO_AUTO_DISMISS_DAYS)), SEVERE_LEVELS)


def step(store: Any, known: Any, now: dt.datetime | None = None) -> None:
    """A hatterszal minden korben hivja; maga donti el, kell-e dolgoznia. SOHA nem dob kivetelt."""
    now = now or core.utcnow()
    mode = core.CFG["NOVELTY_MODE"]
    STATE["mode"] = mode
    if mode != "report" or store is None:
        return
    try:
        if not store.nov_meta("next_from"):
            store.nov_set_meta("norm", NORM_VERSION)  # uj telepites: a minta mar az uj sablonkepzessel kerul be
            live_from = (now - dt.timedelta(seconds=VL_OFFSET_S + 30)).replace(microsecond=0)
            store.nov_set_meta("next_from", core.iso(live_from))
            days = core.CFG["NOVELTY_BACKFILL_DAYS"]
            if days > 0:
                start = live_from - dt.timedelta(days=days)
                for k, v in (("bf_start", core.iso(start)), ("bf_next", core.iso(start)), ("bf_end", core.iso(live_from)),
                             ("backfill", "running")):
                    store.nov_set_meta(k, v)
            else:
                store.nov_set_meta("learn_until", core.iso(now + dt.timedelta(hours=core.CFG["NOVELTY_LEARN_HOURS"])))
        _migrate(store)
        STATE["next_from"] = store.nov_meta("next_from")
        STATE["backfill"] = store.nov_meta("backfill", "")
        STATE["learning_until"] = store.nov_meta("learn_until", "")
        if STATE["backfill"] == "running":
            try:
                _backfill_chunk(store, now)
            except (OSError, ValueError):
                _backfill_failed(store, now)
                raise
            return
        _scan(store, known, now)
        STATE["error"] = ""
    except (OSError, ValueError) as e:
        STATE["error"] = f"{type(e).__name__}: {e}"[:200]
        core.log(f"novelty: query failed: {e}", key="novelty", event="novelty.query.failed", level="warning", error=type(e).__name__)
    except Exception as e:  # noqa: BLE001 - a hatterszal ne haljon meg
        STATE["error"] = f"{type(e).__name__}: {e}"[:200]
        core.log(f"novelty: unexpected error: {type(e).__name__}: {e}", key="novelty", event="novelty.error", level="error", error=type(e).__name__)


def run_loop(store: Any, get_known: Callable[[], Any], period_s: float = 20) -> None:
    """A sajat szal ciklusa (a service_loop inditja). A step() sajat hibait elnyeli. Leall: lifecycle.stop_all()."""
    while not lifecycle.stopping():
        try:
            step(store, get_known())
        except Exception as e:  # noqa: BLE001
            core.log(f"novelty loop error: {type(e).__name__}: {e}", key="novelty_loop", event="novelty.loop.error", level="error", error=type(e).__name__)
        lifecycle.sleep(period_s)


def status(store: Any) -> dict[str, Any]:
    c = store.nov_counts() if store is not None else {"patterns": 0, "open_findings": 0}
    return dict(STATE) | c | {"interval_min": core.CFG["NOVELTY_INTERVAL_MIN"], "spike_factor": core.CFG["NOVELTY_SPIKE_FACTOR"],
                              "spike_min": core.CFG["NOVELTY_SPIKE_MIN"]}


def digest_lines(store: Any, t_from: dt.datetime, t_to: dt.datetime, limit: int = 10) -> list[str]:
    """A napi osszefoglalo bemenetenek szakasza: az ablakban talalt, meg nem elintezett leletek (sulyossag, majd gyakorisag szerint)."""
    if store is None or core.CFG["NOVELTY_MODE"] != "report":
        return []
    lo, hi = core.iso(t_from), core.iso(t_to)
    items = [i for i in store.nov_findings("open", since=lo, limit=300) if i["ts"] <= hi]
    if not items:
        return []
    items.sort(key=lambda i: (level_rank(i["level"]), -i["hits"]))
    out = ["== New log patterns / rate spikes found by a detector (never seen before, or far above their normal rate). "
           "They are NOT necessarily problems: report one only if the text itself shows a real fault; otherwise ignore it."]
    for i in items[:limit]:
        what = "NEW" if i["kind"] == "new" else f"SPIKE (usual ~{i['baseline']:g} per window)"
        out.append(f"{i['host']} | {i['ident']} | {i['level']} | {what} {i['hits']}x | {prefilter.cut(i['tmpl'], 160)}")
    if len(items) > limit:
        out.append(f"(+{len(items) - limit} more not shown)")
    return out
