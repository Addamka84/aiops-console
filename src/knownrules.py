"""Ismert zaj es ugyek, a 'known' dokumentum (P1/7, az aiops.py szetbontasa): a 'known' dokumentum ellenorzese (validate_known), a szabalyok
alkalmazasa (Known: zaj, snooze, must_keep, ismert ugyek), a must_keep-utkozes es a lejarati ido ertelmezese."""
import datetime as dt
import json
import re
from collections.abc import Iterable
from typing import Any

import regex_guard
from core import CFG, utcnow

MUST_KEEP_MAX, MUST_KEEP_MAX_LEN = 200, 300


def validate_known(d: Any) -> list[str]:
    """A known-dokumentum ellenorzese -> hibak listaja (ures = rendben). A '_' kezdetu kulcsok megjegyzesek."""
    if not isinstance(d, dict):
        return ["the document must be a JSON object"]
    errs: list[str] = []
    for k in d:
        if k not in ("context", "noise", "known_issues", "snoozes", "must_keep") and not str(k).startswith("_"):
            errs.append(f"{k}: unknown top-level key")
    mk = d.get("must_keep", [])
    if not isinstance(mk, list) or not all(isinstance(x, str) and 0 < len(x.strip()) <= MUST_KEEP_MAX_LEN for x in mk):
        errs.append(f"must_keep: must be a list of non-empty sample lines (max {MUST_KEEP_MAX_LEN} characters each)")
    elif len(mk) > MUST_KEEP_MAX:
        errs.append(f"must_keep: at most {MUST_KEEP_MAX} sample lines")
    ctx = d.get("context", [])
    if not isinstance(ctx, list) or not all(isinstance(x, str) for x in ctx):
        errs.append("context: must be a list of strings")
    noise = d.get("noise", [])
    if not isinstance(noise, list):
        errs.append("noise: must be a list of regex strings")
    else:
        for i, x in enumerate(noise):
            if not isinstance(x, str):
                errs.append(f"noise[{i}]: must be a string")
                continue
            try:
                re.compile(x)
            except re.error as e:
                errs.append(f"noise[{i}]: invalid regex ({e})")
    ki = d.get("known_issues", [])
    if not isinstance(ki, list):
        errs.append("known_issues: must be a list")
    else:
        seen = set()
        for i, k in enumerate(ki):
            if not isinstance(k, dict):
                errs.append(f"known_issues[{i}]: must be an object")
                continue
            kid = k.get("id")
            if not isinstance(kid, str) or not kid.strip():
                errs.append(f"known_issues[{i}]: 'id' is required")
            elif kid in seen:
                errs.append(f"known_issues[{i}]: duplicate id {kid!r}")
            else:
                seen.add(kid)
            if not isinstance(k.get("note"), str) or not k.get("note", "").strip():
                errs.append(f"known_issues[{i}]: 'note' is required")
            for field in ("match", "match_output", "match_alert"):
                v = k.get(field)
                if v is None and field in ("match_output", "match_alert"):
                    continue
                if not isinstance(v, str) or not v:
                    errs.append(f"known_issues[{i}]: '{field}' must be a non-empty regex string")
                    continue
                try:
                    re.compile(v)
                except re.error as e:
                    errs.append(f"known_issues[{i}].{field}: invalid regex ({e})")
    sn = d.get("snoozes", [])
    if not isinstance(sn, list):
        errs.append("snoozes: must be a list")
    else:
        seen = set()
        for i, s in enumerate(sn):
            if not isinstance(s, dict):
                errs.append(f"snoozes[{i}]: must be an object")
                continue
            sid = s.get("id")
            if not isinstance(sid, str) or not sid.strip():
                errs.append(f"snoozes[{i}]: 'id' is required")
            elif sid in seen:
                errs.append(f"snoozes[{i}]: duplicate id {sid!r}")
            else:
                seen.add(sid)
            rx = s.get("regex")
            if not isinstance(rx, str) or not rx:
                errs.append(f"snoozes[{i}]: 'regex' must be a non-empty regex string")
            else:
                try:
                    re.compile(rx)
                except re.error as e:
                    errs.append(f"snoozes[{i}].regex: invalid regex ({e})")
            until = parse_until(s.get("until"))
            if until is None:
                errs.append(f"snoozes[{i}]: 'until' must be a UTC time like 2026-01-31T12:00:00Z")
            elif until > utcnow().replace(tzinfo=None) + dt.timedelta(hours=SNOOZE_MAX_HOURS + 1):
                # a 90 napos plafon a teljes dokumentumra is (korabban csak a javaslat-patch utjan; audit L1): tartos nemitasra a zajszabaly valo
                errs.append(f"snoozes[{i}]: a snooze is limited to 90 days; use a noise rule for permanent muting")
            if "note" in s and not isinstance(s["note"], str):
                errs.append(f"snoozes[{i}]: 'note' must be a string")
    if not errs:   # katasztrofalis visszalepes (ReDoS) elleni proba: a regexek kulon alfolyamatban, idokorlattal (regex_guard.py)
        rxs = [x for x in d.get("noise", []) if isinstance(x, str)]
        rxs += [v for k in d.get("known_issues", []) for v in (k.get("match"), k.get("match_output"), k.get("match_alert")) if isinstance(v, str)]
        rxs += [x["regex"] for x in d.get("snoozes", []) if isinstance(x.get("regex"), str)]
        bad = regex_guard.check(rxs)
        if bad:
            errs.append(bad)
        else:   # a regexek biztonsagosak: egyik se nyelje el a must_keep mintasorokat (a kapu masodik vedvonala: a kezi PUT-ra es a jovahagyasra is vonatkozik)
            # az ismert ugyek 'match' regexe is elnyel sorokat (a modell bemenetebol es a bizonyitekbol): nem lehet mindenre illeszkedo (audit L1).
            # Egy KONKRET hibas eszkoz ismert ugye illeszkedhet must_keep-szeru sorra (pl. a cserere varo lemez SMART-hibaja), ezert itt a
            # gazdagep- es eszkozfuggetlen altalanos mintasorokat nezzuk, nem a must_keep listat.
            for i, k in enumerate(d.get("known_issues", [])):
                if isinstance(k, dict) and isinstance(k.get("match"), str):
                    gen = [c for c in GENERIC_CANARIES if re.search(k["match"], c, re.I)]
                    if gen:
                        errs.append(f"known_issues[{i}].match: too broad, it matches generic text ({gen[0]!r}); name the host / unit / device")
                if isinstance(k, dict) and isinstance(k.get("match_alert"), str):
                    gen = [c for c in GENERIC_ALERT_CANARIES if re.search(k["match_alert"], c, re.I)]
                    if gen:
                        errs.append(f"known_issues[{i}].match_alert: too broad, it matches a generic alert ({gen[0]!r}); name the host and the device")
            pairs = [(f"noise[{i}]", x) for i, x in enumerate(d.get("noise", []))] + [(f"snoozes[{i}]", s["regex"]) for i, s in enumerate(d.get("snoozes", []))]
            for label, rx in pairs:
                hit = must_keep_conflict(rx, d.get("must_keep", []))
                if hit:
                    errs.append(f"{label}: matches a must_keep line ({hit[:80]!r}); critical events must never be suppressed")
    return errs


def must_keep_conflict(rx: Any, lines: Iterable[str]) -> str | None:
    """Az elnyelo regex (zaj / snooze) illeszkedik-e a must_keep mintasorok valamelyikere? -> az elso illeszkedo sor vagy None.
    A mintasorban a szamok <N> helyorzok is lehetnek (mint a novelty-sablonokban): ezt egy tobbjegyu szamra cserelve is probaljuk."""
    try:
        c = re.compile(rx)
    except (re.error, TypeError):
        return None
    for line in lines:
        if c.search(line) or c.search(line.replace("<N>", "123")):
            return line
    return None


UNTIL_FMT = "%Y-%m-%dT%H:%M:%SZ"


SNOOZE_MAX_HOURS = 24 * 90


# Gazdagep-, egyseg- es eszkozfuggetlen altalanos naplosorok: egy ismert ugy nem illeszkedhet rajuk (akkor mindenre illeszkedne; audit L1)
GENERIC_CANARIES = ("ERROR: something failed", "x", "a b c 1 2 3", "kernel: Out of memory: Killed process 1234 (app)", "CRITICAL unhandled exception in worker",
                    "sshd[1]: Accepted publickey for root from 10.0.0.1 port 22", "sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh",
                    "systemd[1]: app.service: Failed with result 'exit-code'.")


# Altalanos riasztas-szovegek: egy ismert ugy 'match_alert' regexe nem illeszkedhet rajuk (akkor az osszes ilyen riasztast elnyelne)
GENERIC_ALERT_CANARIES = ("[FIRING] DiskSmartFailed x1 Lemez SMART hiba (FAILED self-check): somehost / ata-DISK_MODEL_SERIAL",
                          "[FIRING] HostRebooted x1 somehost rebooted", "[FIRING] KumaMonitorDown x1 Uptime Kuma: some service DOWN",
                          "[FIRING] JournaldCritical x1 Hiba/kritikus journal-sor: somehost / someunit (1 db)",
                          "[FIRING] NFSServerNotResponding x1 NFS server somehost not responding", "x")


def parse_until(v: Any) -> dt.datetime | None:
    """'2026-01-31T12:00:00Z' -> datetime (naiv UTC) | None ha ervenytelen."""
    if not isinstance(v, str):
        return None
    try:
        return dt.datetime.strptime(v, UNTIL_FMT)
    except ValueError:
        return None


class Known:
    def __init__(self, path: str | None = None, data: dict[str, Any] | None = None) -> None:
        if data is None:
            path = path or CFG["KNOWN_FILE"]
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        d = data
        self.context = [str(x) for x in d.get("context", [])]
        self.noise = [re.compile(x) for x in d.get("noise", [])]
        # Lejarati idovel ideiglenesen elnemitott sorok: a lejarat az osztalyozas pillanataban szamit (nincs ujratoltes)
        self.snoozes = [{"id": s["id"], "regex": s["regex"], "rx": re.compile(s["regex"]),
                         "until": parse_until(s["until"]), "note": s.get("note", "")} for s in d.get("snoozes", [])]
        self.issues: list[dict[str, Any]] = []
        for k in d.get("known_issues", []):
            self.issues.append({
                "id": k["id"], "note": k["note"],
                "match": re.compile(k["match"]),
                "match_output": re.compile(k.get("match_output", k["match"]), re.I),
                "match_alert": re.compile(k["match_alert"], re.I) if k.get("match_alert") else None,
            })

    def alert_issue(self, text: Any) -> dict[str, Any] | None:
        """Egy riasztas szovegere illeszkedo ismert ugy (csak a kifejezett 'match_alert' regex szamit) vagy None."""
        for ki in self.issues:
            if ki["match_alert"] is not None and ki["match_alert"].search(str(text or "")):
                return ki
        return None

    def classify_idx(self, text: str, now: dt.datetime | None = None) -> tuple[str, Any]:
        """-> ('noise', index) | ('snooze', snooze_dict) | ('known', issue_dict) | ('keep', None)"""
        for i, rx in enumerate(self.noise):
            if rx.search(text):
                return "noise", i
        if self.snoozes:
            now = now or utcnow().replace(tzinfo=None)
            for s in self.snoozes:
                if s["until"] > now and s["rx"].search(text):
                    return "snooze", s
        for ki in self.issues:
            if ki["match"].search(text):
                return "known", ki
        return "keep", None

    def classify_row(self, text: str) -> tuple[str, dict[str, Any] | None]:
        """-> ('noise', None) | ('known', issue) | ('keep', None); az aktiv snooze zajnak szamit"""
        kind, what = self.classify_idx(text)
        if kind == "snooze":
            return "noise", None
        return kind, (what if kind == "known" else None)

    def post_filter(self, issues: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """A modell kimenetebol kiveszi az ismert ugyeket. -> (megtartott, eldobott)"""
        keep, dropped = [], []
        for i in issues:
            txt = " ".join(str(i.get(k, "")) for k in ("title", "evidence", "likely_cause", "id"))
            if any(ki["match_output"].search(txt) for ki in self.issues):
                dropped.append(i)
            else:
                keep.append(i)
        return keep, dropped
