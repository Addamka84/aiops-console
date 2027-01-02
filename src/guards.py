"""A modell kimenetenek orei (P1/7, az aiops.py szetbontasa): kodbol szamolt, determinisztikus javitasok a modell ugyein
(hostok es ok-idezet a bemenetbol, sulyossagi plafonok, elavult / megoldott / egyszeri ugyek, Kuma-monitor hostjai, fokusz az
incidensre) es az osszegzes egyeztetese. Tiszta fuggvenyek: bemenet a modell kimenete es a bemenet sorai, hivas nincs."""
import datetime as dt
import re
from collections.abc import Iterable, Sequence
from typing import Any

import core
from alertev import rule_of
from core import SEVERITIES, log
from prefilter import FILTERED_SECTIONS, KUMA_APPS, SourceLine, cut, parse_ts, row_text, severe_event


Issues = list[dict[str, Any]]    # a modell ugyei (title, severity, status, hosts, ...)
Notes = list[str]                # az orok megjegyzesei (a jelentes [guard: ...] reszebe)


_ACK_RX = re.compile(r"(?i)\b(already acknowledged|acknowledged|known issue|already known)\b")


LIST_SUMMARY_RX = re.compile(r"\d+ issue\(s\): \[\w.*?(?: \((\d+ known issue\(s\) left out)\))?\.$", re.S)   # a consistent_summary felsorolasa


def consistent_summary(summary: str, issues: Issues, dropped: list, known_rx: Iterable[re.Pattern] = (), known_present: bool = False,
                       changed: bool = False) -> str:
    """Ha az utoszures ismert ugyet dobott el, vagy a modell osszefoglaloja egy ismert ugyre hivatkozik (a match_output regexe szerint, vagy
    - ha a bemenetben volt 'Known issues present' szakasz - 'acknowledged' / 'known issue' szoval), a szoveg ismert ugyrol beszel
    (2026-11-24: a kiszurt NAS-lemezhiba 'a legkritikusabb' maradt; kesobb 'A critical disk failure ... (already acknowledged)').
    Ilyenkor a megmaradt ugyekbol determinisztikus osszefoglalo keszul. Akkor is, ha egy vedelem (changed) egy ugy sulyossagat vagy
    allapotat atirta (2026-11-25: a 'resolved/low'-ra tett mentes- es Cloudflare-ugy a szovegben 'is failing' maradt)."""
    s = str(summary or "")
    mentions = sum(1 for rx in known_rx if rx.search(s)) or (1 if known_present and _ACK_RX.search(s) else 0)
    if not dropped and not mentions and not changed:
        return summary
    n_known = max(len(dropped), mentions)
    known = f" ({n_known} known issue(s) left out)" if n_known else ""
    if not issues:
        return f"No new issues{known}."
    top = sorted(issues, key=lambda i: (i.get("status") == "resolved",
                                        -SEVERITIES.index(i["severity"]) if i.get("severity") in SEVERITIES else 0))
    parts = [f"[{i.get('severity', '?')}{', resolved' if i.get('status') == 'resolved' else ''}] {cut(i.get('title', ''), 90)}" for i in top[:5]]
    return f"{len(issues)} issue(s): " + "; ".join(parts) + f"{known}."


def ground_issues(issues: Issues, user: str) -> tuple[Issues, int]:
    """A modell kimenetenek megalapozas-ellenorzese: egy ugy 'hosts' listajaban csak olyan nev maradhat, amely a bemenetben szerepel
    (a kitalalt gep / eszkoz kikerul). -> (ugyek, az eltavolitott nevek szama). Az ugy maga megmarad: a bizonyitek tovabbra is latszik."""
    low = user.lower()
    removed = 0
    out = []
    for i in issues:
        hosts = [h for h in i.get("hosts", []) if str(h).strip() and str(h).lower() in low]
        removed += len(i.get("hosts", [])) - len(hosts)
        out.append(dict(i, hosts=hosts))
    if removed:
        log(f"grounding: removed {removed} name(s) that are not in the input from the model output", key="grounding", event="guard.grounding", removed=removed)
    return out, removed


def text_ungrounded(issues: Issues, summary: str, user: str, topo: Any) -> list[str]:
    """Megfigyelo (shadow) or, 2.1.0-alpha.14: a modell SZOVEGEBEN (osszefoglalo, cim, ok, javaslat, hosts) emlitett topologia-eszkozok,
    amelyek a tenyleges bemenetben nem szerepelnek (a bemenet topologia-szakasza mar csak az erintett eszkozoket es fuggosegeiket
    tartalmazza, igy ami ezen kivul esik, az a modell sajat hozzateteleke). Nem modosit semmit: az eredmenyt az incidensfej
    (ungrounded_text) es a metrika (guard="grounding_text") rogziti, hogy elo forgalmon merjuk, mielott torolne vagy jelolne."""
    if not topo:
        return []
    given = set(topo.match([user], limit=1000))
    texts = [summary] + [str(i.get(k) or "") for i in issues for k in ("title", "likely_cause", "suggested_action")]
    texts += [str(h) for i in issues for h in i.get("hosts", [])]
    return [topo.assets[a].get("name") or a for a in topo.match(texts, limit=50) if a not in given][:12]


_UNKNOWN_CAUSE_RX = re.compile(r"^\W*(unknown|undetermined|not determinable|cannot be determined|could not be determined|not shown)\b", re.I)


_QUOTE_MIN = 10


# Csak a hiba TENYET mutato sorok (systemd / Kuma / altalanos kilepes): okkent idezve nem bizonyitek arra, MIERT (2026-11-26: a logrotate- es a
# mount-incidensnel a modell a "Failed with result 'exit-code'" sort idezte okkent). A normalizalt szovegre illesztjuk (szamok -> 0).
_SYMPTOM_RX = re.compile(r"failed with result|(?:main |control )?process exited|exited with (?:exit )?(?:code|status)|code=exited|status=0"
                         r"|failed all 0 attempts|pending: failed|\bis down\b|\bwent down\b|\bstopped responding\b|start request repeated too quickly"
                         r"|failed to start\b|entered failed state|unit .* failed\b|failed to mount \S+\.mount(?: - \S+)?\.?$"
                         r"|^traceback \(most recent call last\)|^raise \w+\($|^(?:\w+ )?error:?$"
                         # 2026-11-27: Tuya 'Failed to refresh device state for X. Device reported erro...' (a valodi hibakod levagva)
                         r"|failed to (?:refresh|update|poll) (?:device )?(?:state|status|data)(?: for \S+)?\.?"
                         r"(?: device reported erro\w*(?:\.\.\.|…)?)?$"
                         # a riasztas szovege maga ('[FIRING] KumaMonitorDown x0 Uptime Kuma: Speaker-Bedroom LE ALLT'): a tenyt mondja, nem az okat
                         r"|^\[firing\]|\ble allt\b")


def _qnorm(s: str) -> str:
    """Idezet-osszeveteshez: kisbetu, a szamok <n>-ne (a bemenetben <N> all), az idezojelek / backtickek ki, a szokozok osszevonva."""
    s = str(s or "").lower().replace("<n>", "0")
    s = re.sub(r"\d+(?:[.,:]\d+)*", "0", s)
    s = re.sub(r"[`'\"‘’“”]", "", s)
    return re.sub(r"\s+", " ", s).strip()


def _quote_found(quote: str, user_n: str) -> bool:
    """Az idezet (vagy '...'-tal tagolt leghosszabb darabja) szerepel-e a normalizalt bemenetben (legalabb _QUOTE_MIN karakterrel)."""
    parts = [p.strip(" .,;:|") for p in re.split(r"\.\.\.|…", _qnorm(quote))]
    parts = [p for p in parts if len(p) >= _QUOTE_MIN]
    return bool(parts) and max(parts, key=len) in user_n


def guard_cause(issues: Issues, user: str, lines: Sequence[SourceLine] | None = None) -> tuple[Issues, Notes]:
    """A 'likely_cause' megalapozasa (2026-11-26: a 6 ertekelt incidensbol 5-ben rossz volt az ok; a modell talalgatott: 'USB-lemez' egy
    syno-backup csatolasnal, 'jogosultsag, teli lemez vagy rossz konfig' egy logrotate-hibanal, amelynek a naploja mast mondott).
    A modell a cause_quote-ba egy bemeneti sor szo szerinti reszletet ir; itt ellenorizzuk, hogy tenyleg ott van-e. Az ugy kap egy
    cause_basis mezot: log (az idezet a bemenetben van) | symptom (az idezet a bemenetben van, de csak a hiba tenyet mutatja, az okat nem) |
    inferred (nincs idezet, vagy nem talalhato: kovetkeztetes) | unknown (a modell maga mondta, hogy ismeretlen). A nem talalt idezet kikerul
    (ne latsszon bizonyiteknak). A 'log' annyit mond, hogy az idezet bizonyitek-sor, nem azt, hogy a sor bizonyitja az okot.
    lines: a bemenet bizonyitek-sorai; megadva csak ezekben keresunk, soronkent (a topologia-szakasz, a hipotezis, az ismert ugyek jegyzete
    es a szakaszcimek nem szamitanak). Nelkule a teljes bemenet szamit. Az idezett sor gepet a guard_cause_hosts nezi. -> (ugyek, megjegyzesek)."""
    texts = [_qnorm(user)] if lines is None else [_qnorm(ln.text) for ln in lines]
    out, notes = [], []
    for i in issues:
        quote = cut(str(i.get("cause_quote") or "").strip(), 200)
        if _UNKNOWN_CAUSE_RX.match(str(i.get("likely_cause") or "")):
            basis = "unknown"
            quote = ""
        elif quote and any(_quote_found(quote, t) for t in texts):
            basis = "symptom" if _SYMPTOM_RX.search(_qnorm(quote)) else "log"
        else:
            if quote:
                notes.append(f"'{cut(i.get('title', ''), 60)}': the quoted cause line is not in the " + ("input" if lines is None else "log evidence of the input"))
            basis, quote = "inferred", ""
        out.append(dict(i, cause_quote=quote, cause_basis=basis))
    if notes:
        log("cause grounding: " + "; ".join(notes), key="cause_grounding", event="guard.cause", notes=len(notes))
    return out, notes


GENERIC_TERMS = {"home","assistant", "network", "remote", "server", "media", "cloud", "supervisor", "backup", "docker", "linux", "debian", "ubuntu",
                 "router", "storage", "camera", "cameras", "production", "internet", "public", "private", "access", "service", "services",
                 "matter", "tube", "uptime", "intel", "dell", "raspberry", "nvidia"}


_PROPER_RX = re.compile(r"(?:(?<=[\w,] )|(?<=\())[A-Z][A-Za-z0-9]{3,}")


def vocabulary(known: Any) -> set[str]:
    """Azok a nevek, amelyeket a modell a LAB FACTS-bol / topologiabol 'tud', de a naplo nem feltetlen emlit (pl. Immich, Plex).
    Csak ez a keszlet vizsgalhato megbizhatoan: egy tetszoleges szo nem mondhato meg, hogy 'szolgaltatasnev'-e."""
    terms: set[str] = set()
    for line in getattr(known, "context", []) or []:
        terms.update(t.lower() for t in _PROPER_RX.findall(" " + line))
    if core.TOPOLOGY:    # csak a szamjegyet tartalmazo azonositok (homesrv3, plex1): az altalanos szavak (network, remote, home) hamis jelzest adnanak
        for aid in core.TOPOLOGY.assets:
            for t in re.findall(r"[A-Za-z][A-Za-z0-9]{4,}", str(aid)):
                if any(c.isdigit() for c in t):
                    terms.add(t.lower())
    return terms - GENERIC_TERMS


def detector_cap(job: dict[str, Any]) -> str | None:
    """'count' szabaly-riasztas (vagy a visszajatszott regi detektor-riasztas) altal kivaltott incidensnel a BEALLITOTT sulyossag a plafon (a modell nem emelheti fole:
    a feltetel szuk, ember altal irt, a modell 'kovetkezmeny'-allitasait nem tamasztja ala tobb bizonyitek; dontes 2026-12-01: csak a count
    szabalyokra, a raw/silence szabalyoknal, pl. JournaldCritical, nincs plafon). Csomagnal (tobb riasztas) csak akkor, ha MINDEN elemnek van
    ilyen forrasa; akkor a legmagasabb beallitott sulyossag. -> sulyossag vagy None."""
    items = job.get("items") or [job]
    sevs = []
    for it in items:
        d = it.get("detector")
        if d:
            sevs.append(d.get("severity", "medium"))
            continue
        rs = [r for r in (rule_of(lab) for lab in it.get("alert_labels") or []) if r and r.get("kind") == "count"]
        if not rs:
            return None
        sevs.append(max((r.get("severity", "medium") for r in rs), key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else -1))
    sevs = [s for s in sevs if s in SEVERITIES]
    return max(sevs, key=SEVERITIES.index) if sevs and len(sevs) == len(items) else None


STALE_H = 2        # ennyi oranal regebben abbamaradt minta mar nem 'folyamatban levo' problema


SYSLOG_LEVELS = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "error": 3, "warning": 4, "warn": 4, "notice": 5, "info": 6, "debug": 7}


def row_level(sec: str, x: dict[str, Any]) -> int | None:
    """Syslog-szint (0 emerg .. 7 debug) egy nyers mintasorhoz, vagy None, ha nem ismert. A Docker-sorok 'hibajelleguek' (regex), a
    naplo nem ad szintet: err (3)."""
    if sec == "a":
        return SYSLOG_LEVELS.get(str(x.get("severity", "")).lower())
    if sec == "b":
        try:
            return int(str(x.get("PRIORITY")))     # None -> "None" -> ValueError (mint eddig a TypeError)
        except (TypeError, ValueError):
            return None
    return 3


def timed_rows(known: Any, raw: dict[str, Any]) -> list[tuple]:
    """A modellnek atadott (nem zaj, nem ismert) mintasorok: (host, azonosito, utolso elofordulas, syslog-szint, elso elofordulas) a stale-,
    szint- es sorozat-ellenorzeshez."""
    out = []
    for sec, hf, idf in FILTERED_SECTIONS:
        for x in raw.get(sec, []) or []:
            if known.classify_row(row_text(x, hf, idf))[0] in ("noise", "known"):
                continue
            out.append((str(x.get(hf, "")).lower(), str(x.get(idf, "")).lower(), parse_ts(x.get("last")), row_level(sec, x),
                        parse_ts(x.get("first")), _qnorm(str(x.get("_msg", "")))))
    return out


_MSG_MIN = 12      # ennyi karakter (normalizalva) kell, hogy az uzenet szovege onmagaban azonositsa a bizonyito sort


def _issue_rows(i: dict[str, Any], rows: list[tuple]) -> list[tuple]:
    """Az ugy bizonyito mintasorai: a hoszt az ugy hosts-listajaban, es vagy az azonosito (>= 3 jel) a cimben vagy a bizonyitekban
    (szokozok nelkul is: 'Home Assistant' ~ 'homeassistant'), vagy a sor uzenete (legalabb _MSG_MIN jel, normalizalva) a bizonyitekban /
    a bizonyitek a sor uzeneteben. 2026-12-02 (az incidens-minosegmeres talalta): a modell 'Backup Job Failure' cimmel, csak az uzenetet
    idezve irta le a backup-run hibajat, az azonosito nelkul; az elavult-ugy vedelem igy nem talalt bizonyito sort, az ugy 'ongoing' maradt."""
    hosts = {str(h).lower() for h in i.get("hosts", [])}
    text = " ".join(str(i.get(k, "")) for k in ("title", "evidence")).lower()
    flat = re.sub(r"[\s_-]+", "", text)
    ev_n = _qnorm(str(i.get("evidence", "")))
    text_n = _qnorm(text)

    def msg_hit(r: tuple) -> bool:
        m = r[5] if len(r) > 5 else ""
        return bool(m) and ((len(m) >= _MSG_MIN and m in text_n) or (len(ev_n) >= _MSG_MIN and ev_n in m))
    return [r for r in rows if r[0] in hosts and ((len(r[1]) >= 3 and (r[1] in text or re.sub(r"[\s_-]+", "", r[1]) in flat)) or msg_hit(r))]


def _quoted_rows(i: dict[str, Any], rows: list[tuple]) -> list[tuple]:
    """Azok a sorok, amelyek uzenetet az ugy bizonyiteka vagy ok-idezete darabonkent (';', '|', '...' kozott) szo szerint idezi."""
    text = _qnorm(f"{i.get('evidence', '')} ; {i.get('cause_quote', '')}")
    parts = [re.sub(r"^0x ", "", p.strip()) for p in re.split(r"\.\.\.|…|;|\|", text)]
    parts = [p for p in parts if len(p) >= _MSG_MIN]
    return [r for r in rows if len(r) > 5 and r[5] and (any(p in r[5] for p in parts) or (len(r[5]) >= _MSG_MIN and r[5] in text))]


def guard_times(issues: Issues, rows: list[tuple]) -> Issues:
    """Az ugy elso es utolso elofordulasa (first_seen / last_seen, UTC) a naplo mintasoraibol, nem a modelltol (2026-12-25: a digest egy 3 perces,
    elozo esti ujrainditast 'Unreachable'-kent irt, idopont nelkul). Ha a bizonyitek szo szerint idez sorokat, csak azok szamitanak, kulonben
    minden sor, ami a hosthoz es az azonositohoz tartozik. Bizonyito sor vagy ismert ido nelkul nincs idopont."""
    out = []
    for i in issues:
        i = {k: v for k, v in i.items() if k not in ("first_seen", "last_seen")}
        hosts = {str(h).lower() for h in i.get("hosts") or []}
        ev = _quoted_rows(i, [r for r in rows if r[0] in hosts]) or _issue_rows(i, rows)
        ev = [r for r in ev if len(r) > 4 and r[2] is not None and r[4] is not None]
        if ev:
            i.update(first_seen=f"{min(r[4] for r in ev):%Y-%m-%dT%H:%M:%SZ}", last_seen=f"{max(r[2] for r in ev):%Y-%m-%dT%H:%M:%SZ}")
        out.append(i)
    return out


def guard_digest_level(issues: Issues, rows: list[tuple], alerts: Sequence[dict] = ()) -> tuple[Issues, Notes]:
    """Napi osszefoglalo (2026-11-25): ha egy 'high'/'critical' ugy MINDEN bizonyito mintasora legfeljebb err-szintu (nincs crit/alert/emerg),
    es nincs hozza nem-informacios Kuma/riasztas esemeny (a hosztja vagy az azonositoja nem szerepel benne), a sulyossag legfeljebb 'medium'
    (az incidensnel mar meglevo 'error-level only' szabaly parja). Bizonyito sor nelkul, vagy ismeretlen szintnel az ugy valtozatlan.
    Hatrany: egy valoban sulyos, de csak err-szinten naplozo hiba is medium marad. -> (ugyek, megjegyzesek)"""
    alert_txt = " ".join(str(a.get("_msg", "")) for a in alerts if severe_event(a)).lower()
    out, notes = [], []
    for i in issues:
        sev = i.get("severity", "info")
        if sev not in SEVERITIES or SEVERITIES.index(sev) <= SEVERITIES.index("medium"):
            out.append(i)
            continue
        ev = _issue_rows(i, rows)
        levels = [r[3] if len(r) > 3 else None for r in ev]
        corroborated = any(r[0] in alert_txt or r[1] in alert_txt for r in ev)
        if ev and all(lv is not None and lv >= 3 for lv in levels) and not corroborated:
            i = dict(i, severity="medium")
            notes.append(f"'{cut(i.get('title', ''), 60)}': severity {sev} -> medium: evidence is error-level only")
        out.append(i)
    return out, notes


def guard_stale(issues: Issues, rows: list[tuple], t_to: dt.datetime, hours: float = STALE_H) -> tuple[Issues, Notes]:
    """Determinisztikus: ha egy 'new'/'ongoing' ugy MINDEN bizonyito mintaja (hoszt az ugy hosts-listajaban, azonosito a cimben/bizonyitekban)
    tobb mint `hours` oraval az ablak vege elott abbamaradt, az ugy 'resolved', a sulyossag legfeljebb 'low' (2026-11-24: az Immich egyszeri
    04:02-es hibasorozata a 08:15-os digestben 'medium/ongoing' maradt, pedig a modell maga irta: 4 oraja nincs ilyen sor).
    Ha nincs azonosithato bizonyito minta, vagy barmelyik friss / idotlen, az ugy valtozatlan. -> (ugyek, megjegyzesek)"""
    t_end = t_to.replace(tzinfo=None) if getattr(t_to, "tzinfo", None) else t_to
    limit = t_end - dt.timedelta(hours=hours)
    out, notes = [], []
    for i in issues:
        if i.get("status") not in ("new", "ongoing"):
            out.append(i)
            continue
        lasts = [r[2] for r in _issue_rows(i, rows)]
        if lasts and all(la is not None and la < limit for la in lasts):
            sev = i.get("severity", "info")
            new_sev = "low" if sev in SEVERITIES and SEVERITIES.index(sev) > SEVERITIES.index("low") else sev
            i = dict(i, status="resolved", severity=new_sev)
            notes.append(f"'{cut(i.get('title', ''), 60)}': no matching lines in the last {hours} h -> resolved"
                         + (f", severity {sev} -> {new_sev}" if new_sev != sev else ""))
        out.append(i)
    return out, notes


def guard_resolved(issues: Issues, rows: list[tuple], alerts: Sequence[dict] = ()) -> tuple[Issues, Notes]:
    """Lezart ('resolved') ugy sulyossaga (2026-11-25: a 'resolved' mentes-hiba 'medium' maradt): legfeljebb 'low'; ha egy nem-informacios
    Kuma/riasztas esemeny alatamasztja (a hosztja vagy az azonositoja szerepel benne: valodi, mar helyreallt kieses), legfeljebb 'medium'.
    Hatrany: egy lezart, de utohatassal jaro hiba (pl. adatvesztes) is csak low/medium. -> (ugyek, megjegyzesek)"""
    alert_txt = " ".join(str(a.get("_msg", "")) for a in alerts if severe_event(a)).lower()
    out, notes = [], []
    for i in issues:
        sev = i.get("severity", "info")
        if i.get("status") != "resolved" or sev not in SEVERITIES:
            out.append(i)
            continue
        keys = {str(h).lower() for h in i.get("hosts", []) if len(str(h)) >= 3} | {r[1] for r in _issue_rows(i, rows)}
        title_w = {w for w in _focus_tokens(i.get("title", "")) if len(w) >= 4 and not w.isdigit() and w not in _FOCUS_STOP}
        hit = alert_txt and (any(k in alert_txt for k in keys) or title_w & _focus_tokens(alert_txt))
        cap = "medium" if hit else "low"
        if SEVERITIES.index(sev) > SEVERITIES.index(cap):
            i = dict(i, severity=cap)
            notes.append(f"'{cut(i.get('title', ''), 60)}': resolved, severity {sev} -> {cap}")
        out.append(i)
    return out, notes


_KUMA_LOG_RX = re.compile(r"Monitor #\S+ '([^']+)':\s*(.*)")       # [MONITOR] WARN: Monitor #34 'GameSRV - CS1.6': Pending: ...


_KUMA_HOOK_RX = re.compile(r"^\[([^\]]+)\]\s*\[[^\]]*\]\s*(.*)", re.S)  # [NSPanel-Office] [🔴 Down] PING 192.0.2.58 ...


def _flat(s: Any) -> str:
    """Monitornev-osszeveteshez: kisbetu, a <N> es a szamok, szokozok, irasjelek nelkul ('GameSRV - CS<N>.<N>' ~ 'GameSRV - CS1.6')."""
    return re.sub(r"[^a-z]+", "", str(s or "").lower().replace("<n>", ""))


def kuma_targets(raw: dict[str, Any], topo: Any) -> tuple[list[tuple[str, str]], set[str]]:
    """A Kuma-monitorok celgepei a nyers sorokbol: [(osszevont monitornev, celgep id)], es a Kuma sajat hosztnevei.
    A cel: a monitornev topologiai talalata (alias: 'GameSRV' -> nihil), ha nincs, az uzenet ELSO talalata (PING / ECONNREFUSED cim).
    Kontener / szolgaltatas celnal a futtato gep (runs_on). A Kuma sajat gepe nem lehet cel."""
    own = {"uptime-kuma", "kuma"}
    events = []
    for x in raw.get("d", []) or []:
        if str(x.get("appname", "")).lower() in KUMA_APPS:
            own.add(str(x.get("host", "")).lower())
            m = _KUMA_LOG_RX.search(str(x.get("_msg", "")))
            if m:
                events.append(m.groups())
    for x in raw.get("c", []) or []:
        if str(x.get("appname", "")).lower() == "kuma":
            m = _KUMA_HOOK_RX.match(str(x.get("_msg", "")))
            if m:
                events.append(m.groups())
    own.discard("")
    if not topo or not events:
        return [], own
    own_ids = {topo.find(h) for h in own} | {topo.find("uptime-kuma")}
    own_ids |= {topo.assets[a].get("runs_on") for a in list(own_ids) if a in topo.assets}
    out = []
    for name, msg in events:
        flat = _flat(name)
        direct = [a for a in topo.match([name]) if a not in own_ids]
        if len(flat) < 3 or (len(flat) < 5 and not direct):   # rovid nev ('Game' csoport) csak kozvetlen topologiai talalattal
            continue
        hits = direct or [a for a in topo.match([msg])[:1] if a not in own_ids]
        for aid in hits[:1]:
            a = topo.assets.get(aid, {})
            tgt = a.get("runs_on") if a.get("kind") in ("container", "service") and a.get("runs_on") else aid
            if (flat, tgt) not in out:
                out.append((flat, tgt))
    return out, own


def guard_monitor_hosts(issues: Issues, rows: list[tuple], raw: dict[str, Any], topo: Any) -> tuple[Issues, Notes]:
    """Kuma-monitor ugyek gepe (2026-11-24: a 'GameSRV - CS1.6' monitor kiesese homesrv-re kerult, mert ott fut a Kuma; a monitor a nihilt
    figyeli). Ha egy ugy cime / bizonyiteka / oka egy Kuma-monitort nevez meg, es a hosts-lista ures vagy a Kuma gepet tartalmazza:
    a monitor celgepe bekerul, a Kuma gepe kikerul (hacsak nincs az ugynek ott mas, nem Kuma bizonyito sora). A cel a topologiabol jon
    (alias / IP); ismeretlen monitornal az ugy valtozatlan. -> (ugyek, megjegyzesek)"""
    targets, own = kuma_targets(raw, topo)
    if not targets:
        return issues, []
    out, notes = [], []
    for i in issues:
        hosts = [str(h) for h in i.get("hosts", [])]
        low = [h.lower() for h in hosts]
        text = _flat(" ".join(str(i.get(k, "")) for k in ("title", "evidence", "likely_cause")))
        tg = [t for f, t in targets if f in text]
        if not tg or (low and not set(low) & own):
            out.append(i)
            continue
        other = {r[0] for r in _issue_rows(i, rows) if r[1] not in KUMA_APPS}
        new = [h for h, lh in zip(hosts, low) if lh not in own or lh in other]
        new += [t for t in dict.fromkeys(tg) if t.lower() not in [h.lower() for h in new]]
        if new != hosts:
            notes.append(f"'{cut(i.get('title', ''), 60)}': hosts {', '.join(hosts) or '-'} -> {', '.join(new)} (Uptime Kuma monitor target)")
            i = dict(i, hosts=new)
        out.append(i)
    return out, notes


def _line_related(ln: SourceLine, issue_ids: set[str], names: set[str], targets: list[tuple[str, str]], topo: Any) -> bool | None:
    """Az idezett sor gepe az ugy valamelyik gepe, vagy fuggosegi kapcsolatban all vele? None: nem dontheto el (ismeretlen gep vagy monitor)."""
    hosts = list(ln.hosts)
    if ln.kuma:                        # a sor gepe a Kumae: a figyelt gep a monitor nevebol (kuma_targets)
        flat = _flat(ln.text)
        watched = [t for f, t in targets if f in flat]
        if not watched:
            return None
        hosts += watched
    if not hosts:
        return None
    if {h.lower() for h in hosts} & names:
        return True
    ids = [topo.find(h) for h in hosts]
    known = {a for a in ids if a}
    if known & issue_ids:
        return True
    import correlation
    if any(issue_ids & (set(correlation.topo_up(topo, a)) | set(correlation.topo_down(topo, a))) for a in known):
        return True
    return None if None in ids else False


def guard_cause_hosts(issues: Issues, lines: Sequence[SourceLine], raw: dict[str, Any], topo: Any,
                      claimed: Sequence[Sequence[Any]] = ()) -> tuple[Issues, Notes]:
    """Az ok-idezet gepe: ha az idezet csak olyan gep soraban van, amely nem az ugy gepe, es a topologia szerint egyikkel sincs fuggosegi
    kapcsolatban (egyik iranyban sem; egy kozos switch vagy host onmagaban nem kapcsolat), az ok 'inferred', az idezet kikerul.
    A guard_monitor_hosts UTAN fut (az a Kuma gepet a figyelt gepre irja at). claimed: a modell eredeti hosts-listai, ugyenkent: a ground_issues
    kiveszi azt a nevet, amely nincs a bemenetben, pedig a topologiaban egy ismert gep neve lehet.
    Ha nem dontheto el (ures hosts, nincs topologia, ismeretlen gep a soron vagy az ugyben), a cimke marad. -> (ugyek, megjegyzesek)"""
    if not topo:
        return issues, []
    targets, _ = kuma_targets(raw, topo)
    out, notes = [], []
    for n, i in enumerate(issues):
        out.append(i)
        names = {str(h).strip().lower() for h in i.get("hosts") or []}
        if i.get("cause_basis") not in ("log", "symptom") or not names:
            continue
        ids = [topo.find(h) for h in names]
        if None in ids:
            continue
        extra = [topo.find(h) for h in (claimed[n] if n < len(claimed) else ())]
        issue_ids = {a for a in ids + extra if a}
        quoted = [ln for ln in lines if _quote_found(str(i.get("cause_quote") or ""), _qnorm(ln.text))]
        if quoted and all(_line_related(ln, issue_ids, names, targets, topo) is False for ln in quoted):
            where = ", ".join(sorted({h for ln in quoted for h in ln.hosts})[:3]) or "another device"
            notes.append(f"'{cut(i.get('title', ''), 60)}': the quoted cause line is from {where}, not related to {', '.join(sorted(names))}")
            out[-1] = dict(i, cause_quote="", cause_basis="inferred")
    if notes:
        log("cause grounding: " + "; ".join(notes), key="cause_grounding_host", event="guard.cause", notes=len(notes))
    return out, notes


BURST_S = 120   # a timing() "single burst" hatara


def guard_burst(issues: Issues, rows: list[tuple], alerts: Sequence[dict] = ()) -> tuple[Issues, Notes]:
    """Egyetlen rovid sorozat (2026-11-26: a bluez 'UUID already registered' ketsoros, egyszeri sorozata 'high/ongoing' lett, miutan a modell
    idezte az okat; a prompt szerint 'a single short burst is low'): ha egy ugy MINDEN bizonyito mintaja egy BURST_S-nel rovidebb sorozat,
    a sulyossag legfeljebb 'low'; ha egy nem-informacios Kuma/riasztas esemeny alatamasztja (mint a guard_resolved-nel), legfeljebb 'medium'.
    Bizonyito minta nelkul, vagy ismeretlen idoadatnal az ugy valtozatlan. Hatrany: egy egyszeri, de sulyos esemeny (pl. egy kernel-hiba)
    is legfeljebb medium, ha riasztas kiserte. -> (ugyek, megjegyzesek)"""
    alert_txt = " ".join(str(a.get("_msg", "")) for a in alerts if severe_event(a)).lower()
    out, notes = [], []
    for i in issues:
        sev = i.get("severity", "info")
        if sev not in SEVERITIES or SEVERITIES.index(sev) <= SEVERITIES.index("low"):
            out.append(i)
            continue
        ev = _issue_rows(i, rows)
        burst = bool(ev) and all(len(r) > 4 and r[2] is not None and r[4] is not None
                                 and (r[2] - r[4]).total_seconds() < BURST_S for r in ev)
        if burst:
            keys = {str(h).lower() for h in i.get("hosts", []) if len(str(h)) >= 3} | {r[1] for r in ev}
            cap = "medium" if alert_txt and any(k in alert_txt for k in keys) else "low"
            if SEVERITIES.index(sev) > SEVERITIES.index(cap):
                i = dict(i, severity=cap)
                notes.append(f"'{cut(i.get('title', ''), 60)}': single short burst, severity {sev} -> {cap}")
        out.append(i)
    return out, notes


_FOCUS_STOP = {"firing","detector", "error", "errors", "records", "record", "minutes", "minute", "lines", "line", "matching", "threshold",
               "last", "count", "hiba", "kritikus", "journal", "sor", "uptime", "kuma", "allt", "down", "critical", "warning", "alert",
               "monitor", "failed", "check", "self", "ellenorzese", "csere", "mentes", "related", "grouped", "into", "this", "incident",
               "with", "from", "more", "than", "alerts", "inthe", "inthelast"} | GENERIC_TERMS


_FOCUS_TOK = re.compile(r"[a-z0-9][a-z0-9._-]*")


def _focus_tokens(text: Any) -> set[str]:
    """Szovegbol osszevetheto tokenek: a szavak, kotojel/pont/alahuzas menten a reszeik is, es a szomszedos 2-3 szo osszevonva
    ('Home Assistant' -> 'homeassistant'). A reszszo-egyezes (homesrv ~ homesrv3) igy nem talalat."""
    words = _FOCUS_TOK.findall(str(text).lower())
    out = set()
    for w in words:
        w = w.strip("._-")
        if w:
            out.add(w)
            out.update(p for p in re.split(r"[._-]+", w) if p)
    flat = [re.sub(r"[._-]+", "", w) for w in words]
    for n in (2, 3):
        out.update("".join(flat[k:k + n]) for k in range(len(flat) - n + 1))
    return out


def _camel(name: Any) -> str:
    return " ".join(re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", str(name)))


def incident_anchors(job: dict[str, Any], evidence: dict[str, Any] | None = None) -> set[str]:
    """Az incidenshez tartozo nevek: a riasztasok cimkeinek ertekei (host, azonosito, monitor), a detektor csoportja, a bizonyito sorok
    hosztja es azonositoja, a topologia altal felismert eszkozok, a korrelacio eszkozei, es a riasztas szovegenek / nevenek szavai
    (CamelCase szetbontva, osszevonasokkal). Altalanos szavak (error, firing, home, ...) nelkul. -> halmaz (kisbetus)"""
    items = job.get("items") or [job]
    texts, vals = [], []
    for it in items:
        texts.append(re.sub(r"^\s*\[[A-Z]+\]\s*\S+\s*(x\d+)?", " ", str(it.get("text", ""))))
        for lab in it.get("alert_labels") or []:
            for k, v in lab.items():
                if k == "alertname":
                    texts.append(_camel(v))
                elif k != "severity":
                    vals.append(str(v))
        det = it.get("detector") or {}
        vals += [str(v) for v in (det.get("group") or {}).values()]
    for line in (evidence or {}).get("kept") or []:
        vals += [p.strip() for p in str(line).split("|")[:2]]
    corr = job.get("correlation") or {}
    vals += [str(c) for c in corr.get("cis") or []] + ([str(corr["root"])] if corr.get("root") else [])
    if core.TOPOLOGY:
        try:
            import correlation
            cis = [str(c) for c in correlation.resolve_cis(core.TOPOLOGY, texts + vals)] + [str(c) for c in corr.get("cis") or []]
            vals += cis
            for c in cis:                          # a fuggok (needed by) is a riasztashoz tartoznak: egy NAS-kieses a rajta fuggo szolgaltatast is erinti
                vals += [str(d) for d in correlation.topo_down(core.TOPOLOGY, c)][:40]
        except Exception:  # noqa: BLE001 - a fokusz csak szukit; hiba eseten a nevek nelkul megy tovabb
            pass
    anchors = {v.strip().lower() for v in vals if len(v.strip()) >= 3}
    for t in texts:
        anchors |= {w for w in _focus_tokens(t) if len(w) >= 4 and not w.isdigit() and w not in _FOCUS_STOP}
    return {a for a in anchors if a not in _FOCUS_STOP}


def _related(i: dict[str, Any], anchors: set[str]) -> bool:
    """Az ugy a riasztashoz kapcsolodik: a cime / bizonyiteka / hosztjai valamelyik horgony-nevet tartalmazzak."""
    toks = _focus_tokens(" ".join([str(i.get("title", "")), str(i.get("evidence", ""))] + [str(h) for h in i.get("hosts", [])]))
    hosts = {str(h).lower() for h in i.get("hosts", [])}
    return bool(anchors & toks) or bool(anchors & hosts)


def focus_rank(issues: Issues, anchors: set[str]) -> Issues:
    """2.1: az incidens ugyeinek sorrendje: elol a riasztashoz kapcsolodok (a modell sorrendjeben), utana a tobbi. Minden ugy 'focus' mezot kap
    ('alert' / 'other'); horgony nelkul mind 'alert' (nem dontheto el). A lista cime a sorrend elso ugyebol jon: 2.0.0-ban a vedelmek
    altal egyforma sulyossagura allitott ugyek kozul veletlenszeru (a riasztastol fuggetlen) lett a cim, pl. egy DHCP-riasztase 'NFS Domain Mapping Warning'.
    A sulyossagot es a tartalmat nem modositja."""
    out = []
    for i in issues:
        j = dict(i)
        j["focus"] = "alert" if not anchors or _related(i, anchors) else "other"
        out.append(j)
    return [i for i in out if i["focus"] == "alert"] + [i for i in out if i["focus"] == "other"]


def guard_focus(issues: Issues, anchors: set[str], summary: str = "") -> tuple[Issues, Issues, str, Notes]:
    """Incidens-fokusz (2026-11-25: a HomeAssistantErrors-incidensbe a homenas2 RomM-adatbazis I/O-sora is bekerult): az incidens csak a
    riasztashoz kapcsolodo ugyeket jelenti. Kapcsolodo, ha a cime / bizonyiteka / hosztjai valamelyik horgony-nevet (incident_anchors)
    tartalmazzak. A nem kapcsolodo, legfeljebb 'medium' ugy kikerul (a napi osszefoglalo ugyis jelzi); a 'high'/'critical' marad.
    Ha nincs horgony, vagy egyik ugy sem kapcsolodik, minden valtozatlan (nem dontheto el). Az osszefoglalobol a kivett ugyeket emlito
    mondatok kikerulnek. Hatrany: a riasztastol fuggetlen, kozepes problema csak a kovetkezo napi osszefoglaloban latszik.
    -> (ugyek, kivett ugyek, osszefoglalo, megjegyzesek)"""
    if not anchors or not issues:
        return issues, [], summary, []
    rel = [_related(i, anchors) for i in issues]
    if not any(rel):
        log("focus: no issue names the alert's host or service, output unchanged", key="guard_focus", event="guard.focus")
        return issues, [], summary, []
    kept: list = []
    side: list = []
    for i, r in zip(issues, rel):
        hi = i.get("severity") in SEVERITIES and SEVERITIES.index(i["severity"]) > SEVERITIES.index("medium")
        (kept if r or hi else side).append(i)
    if not side:
        return issues, [], summary, []
    kept_toks = set().union(*(_focus_tokens(" ".join(str(i.get(k, "")) for k in ("title", "evidence"))) for i in kept)) if kept else set()
    marks = set()
    for i in side:
        marks |= {w for w in _focus_tokens(str(i.get("title", ""))) if len(w) >= 4 and w not in _FOCUS_STOP and w not in kept_toks}
        marks |= {str(h).lower() for h in i.get("hosts", []) if str(h).lower() not in anchors}
    sents = re.split(r"(?<=[.!?])\s+", str(summary or "").strip())
    keep_s = [s for s in sents if not (marks & _focus_tokens(s))]
    new_summary = " ".join(keep_s) if keep_s and len(keep_s) < len(sents) else summary
    titles = ", ".join(f"'{cut(i.get('title', ''), 50)}'" for i in side[:3])
    return kept, side, new_summary, [f"focus: {len(side)} issue(s) unrelated to the alert left to the daily digest ({titles})"]


THIN_LINES = 5    # ennyi vagy kevesebb megtartott (nem zaj, nem ismert) naplosor az ablakban = vekony bizonyitek


SILENCE_ALERTS = {"SyslogSourceSilent", "DockerLogsSilent", "JournaldSilent"}   # naplo-elhallgatas riasztasok: a sorok nem a riasztasrol szolnak


def thin_cap(job: dict[str, Any], evidence: dict[str, Any] | None, stats: Any) -> str | None:
    """Incidensnel, ha CSAK naplo-elhallgatas riasztas (SILENCE_ALERTS) valtotta ki, ahhoz nincs sor-szintu bizonyitek, es az ablakban is csak par
    megtartott sor van: az ezekbol szuletett, a riasztastol fuggetlen 'high' nem alapozhato meg (2026-11-22: egyetlen [Warning] 'Aborted connection'
    sorbol 'high' lett). -> 'medium' vagy None. Mas riasztasnal (pl. Kuma 'szolgaltatas all') nincs plafon; a riasztas sajat sulyossagat
    (vmalert notify: direct) ez nem erinti."""
    labels = job.get("alert_labels") or []
    if job.get("kind") != "incident" or evidence is not None or not labels or any(lab.get("alertname") not in SILENCE_ALERTS for lab in labels):
        return None
    kept = (stats or {}).get("kept_lines")
    return "medium" if isinstance(kept, int) and kept <= THIN_LINES else None


def guard_severity(issues: Issues, user: str, evidence: dict[str, Any] | None, vocab: set[str], det_cap: str | None = None,
                   thin: str | None = None) -> tuple[Issues, Notes]:
    """Determinisztikus vedelem a modell sulyossaga ellen (modellfuggetlen). Negy szabaly (a 4.: thin = thin_cap(...), vekony bizonyitek -> 'medium'):
    1) csak err-szintu (journald PRIORITY 3) bizonyitek: legfeljebb 'medium' (a 'critical'/'high' crit/alert/emerg sort kivan);
    2) a kimenet olyan, a lab-tenyek/topologia nevei kozul valo szolgaltatast nevez meg, amely a bemenetben nem szerepel: legfeljebb 'low';
    3) detektoros incidens: legfeljebb a detektor beallitott sulyossaga (det_cap). Minden ugyre vonatkozik, a hatrany: egy kozben talalt, fuggetlen
       sulyosabb problema is ide korlatozodik (a napi osszefoglalo viszont a valos sulyossaggal jelzi).
    -> (ugyek, megjegyzesek). Az ugy megmarad, a bizonyiteka latszik; a megjegyzes a jelentes elejere kerul."""
    low = user.lower()
    notes = []
    out = []
    err_only = evidence is not None and evidence.get("prio") is not None and evidence["prio"] >= 3
    for i in issues:
        text = " ".join(str(i.get(k, "")) for k in ("title", "evidence", "likely_cause", "suggested_action")).lower()
        words = set(re.findall(r"[a-z][a-z0-9]{3,}", text))
        bad = sorted(t for t in vocab & words if t not in low)
        cap, why = None, ""
        for c, w in (("medium" if err_only else None, "evidence is error-level only"),
                     (det_cap, f"above the configured severity of the alert's rule ({det_cap})"),
                     (thin, "thin evidence: no line-level evidence for the alert and only a few log lines in the window"),
                     ("low" if bad else None, f"not in the evidence: {', '.join(bad)}")):
            if c and (cap is None or SEVERITIES.index(c) < SEVERITIES.index(cap)):
                cap, why = c, w
        sev = i.get("severity", "info")
        if cap and sev in SEVERITIES and SEVERITIES.index(sev) > SEVERITIES.index(cap):
            i = dict(i, severity=cap)
            notes.append(f"severity {sev} -> {cap}: {why}")
        elif bad:
            notes.append(f"not in the evidence: {', '.join(bad)}")
        out.append(i)
    notes = list(dict.fromkeys(notes))
    if notes:
        log(f"guard: {len(notes)} note(s) ({'; '.join(notes)})", key="guard_severity", event="guard.severity", notes=len(notes))
    return out, notes


def max_severity(issues: Issues) -> str:
    top = "none"
    for i in issues:
        if SEVERITIES.index(i["severity"]) > (SEVERITIES.index(top) if top in SEVERITIES else -1):
            top = i["severity"]
    return top
