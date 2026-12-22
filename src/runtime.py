"""Futasideju osszekotes: a konfig-tar, a hatterszal (aiops) es a konzol kozott.

- bootstrap(): az elso inditaskor a known-dokumentum betoltese (KNOWN_FILE vagy a beepitett alap)
- get_known(): a hatterszal hivja minden kor elejen; a konfig valtozasat (verzio-azonosito) azonnal felveszi
- validate_doc()/apply_known_patch(): a javaslatok es a PUT-ok kozos ellenorzese
"""
import copy
import datetime as dt
import json
import os
import threading
import time
import uuid
from typing import Any

import aiops
import knownrules
import prefilter
import core
import ingest
import rules
import rulesync
import settings
import maintenance
import topology

DEFAULTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "defaults", "known.default.json")
KEYS = ("known", "settings", "topology", "detectors", "ingest", "rules", "maintenance")
# A 'detectors' kulcs csak olvashato: a motor az alpha.49-ben megszunt (szabalykezelesi terv, 7. lepes); a regi reviziok megmaradnak.
DETECTORS_RETIRED = ("the detectors engine was removed in 2.0.0-alpha.49: use an alert rule of kind 'count' (Alert rules page) instead;"
                     " old detector revisions stay readable")


class DocError(Exception):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


def validate_doc(key: str | None, content: Any) -> Any:
    """-> tisztitott dokumentum; DocError ha ervenytelen."""
    if key == "known":
        errs = knownrules.validate_known(content)
        if errs:
            raise DocError(errs)
        return content
    if key == "settings":
        clean, errs = settings.validate(content)
        if errs:
            raise DocError(errs)
        return clean
    if key == "topology":
        errs = topology.validate(content)
        if errs:
            raise DocError(errs)
        return content
    if key == "detectors":
        raise DocError([DETECTORS_RETIRED])
    if key == "ingest":
        errs = ingest.validate(content)
        if errs:
            raise DocError(errs)
        return content
    if key == "rules":
        errs = rules.validate(content)
        if errs:
            raise DocError(errs)
        return content
    if key == "maintenance":
        errs = maintenance.validate(content, core.TOPOLOGY)
        if errs:
            raise DocError(errs)
        return content
    raise DocError([f"unknown config key {key!r} (expected one of {', '.join(KEYS)})"])


PATCH_KEYS = ("add_noise", "remove_noise", "add_known_issues", "remove_known_issue_ids", "set_context",
              "add_snoozes", "remove_snooze_ids", "prune_expired_snoozes")


def _new_snooze(s: Any, now: dt.datetime, errs: list[str]) -> dict[str, Any] | None:
    """Egy add_snoozes elem -> a dokumentumba kerulo snooze (vagy None + hiba). 'hours' VAGY 'until' kell."""
    if not isinstance(s, dict):
        errs.append("add_snoozes: each item must be an object")
        return None
    extra = [k for k in s if k not in ("id", "regex", "hours", "until", "note")]
    if extra:
        errs.append(f"add_snoozes: unknown field(s) {', '.join(extra)}")
        return None
    if (s.get("hours") is None) == (s.get("until") is None):
        errs.append("add_snoozes: give exactly one of 'hours' or 'until'")
        return None
    until: dt.datetime | None
    if s.get("hours") is not None:
        h = s["hours"]
        if isinstance(h, bool) or not isinstance(h, (int, float)) or not 0 < h <= knownrules.SNOOZE_MAX_HOURS:
            errs.append(f"add_snoozes: 'hours' must be a number between 0 and {knownrules.SNOOZE_MAX_HOURS} (90 days)")
            return None
        until = now + aiops.dt.timedelta(hours=h)
    else:
        until = knownrules.parse_until(s["until"])
        if until is None:
            errs.append("add_snoozes: 'until' must be a UTC time like 2026-01-31T12:00:00Z")
            return None
        if until <= now:
            errs.append("add_snoozes: 'until' is in the past")
            return None
        if until > now + aiops.dt.timedelta(hours=knownrules.SNOOZE_MAX_HOURS):
            errs.append("add_snoozes: a snooze is limited to 90 days; use a noise rule for permanent muting")
            return None
    out = {"id": s.get("id") or "sn-" + uuid.uuid4().hex[:8], "regex": s.get("regex"),
           "until": core.iso(until.replace(microsecond=0))}
    if s.get("note"):
        out["note"] = str(s["note"])[:300]
    return out


def apply_known_patch(doc: dict[str, Any], patch: Any) -> dict[str, Any]:
    """Kis, kovetheto modositas a known-dokumentumon (a javaslatok diffje kicsi marad). -> uj dokumentum"""
    if not isinstance(patch, dict):
        raise DocError(["patch must be an object"])
    errs = [f"{k}: unknown patch key (expected {', '.join(PATCH_KEYS)})" for k in patch if k not in PATCH_KEYS]
    if errs:
        raise DocError(errs)
    d = copy.deepcopy(doc)
    d.setdefault("noise", [])
    d.setdefault("known_issues", [])
    for rx in patch.get("remove_noise", []):
        if rx not in d["noise"]:
            errs.append(f"remove_noise: no such noise regex: {rx!r}")
        else:
            d["noise"].remove(rx)
    for rx in patch.get("add_noise", []):
        if rx in d["noise"]:
            errs.append(f"add_noise: already present: {rx!r}")
        else:
            d["noise"].append(rx)
    ids = [k.get("id") for k in d["known_issues"] if isinstance(k, dict)]
    for kid in patch.get("remove_known_issue_ids", []):
        if kid not in ids:
            errs.append(f"remove_known_issue_ids: no such id: {kid!r}")
        else:
            d["known_issues"] = [k for k in d["known_issues"] if k.get("id") != kid]
    for k in patch.get("add_known_issues", []):
        d["known_issues"].append(k)
    if "set_context" in patch:
        d["context"] = patch["set_context"]
    if any(k in patch for k in ("add_snoozes", "remove_snooze_ids", "prune_expired_snoozes")):
        now = core.utcnow().replace(tzinfo=None)
        sn = d.setdefault("snoozes", [])
        sids = [s.get("id") for s in sn if isinstance(s, dict)]
        for sid in patch.get("remove_snooze_ids", []):
            if sid not in sids:
                errs.append(f"remove_snooze_ids: no such id: {sid!r}")
            else:
                sn[:] = [s for s in sn if s.get("id") != sid]
        if patch.get("prune_expired_snoozes"):
            sn[:] = [s for s in sn if (knownrules.parse_until(s.get("until")) or now) > now]
        for s in patch.get("add_snoozes", []):
            new = _new_snooze(s, now, errs)
            if new is None:
                continue
            if any(x.get("id") == new["id"] for x in sn):
                errs.append(f"add_snoozes: id already present: {new['id']!r}")
            else:
                sn.append(new)
        if not sn:
            d.pop("snoozes", None)
    if errs:
        raise DocError(errs)
    return d


RAW_WAIT_S = 60.0   # ennyit var egy szabalyproba egy masik, epp futo proba lekerdezesere (utana hiba)


class Runtime:
    def __init__(self, store: Any) -> None:
        self.store = store
        self._lock = threading.Lock()
        self._known: Any = None
        self._known_rev = -1
        self._settings_rev = -1
        self._topo_rev = -1
        self._ing_rev = -1
        self._maint_rev = -1
        self._rules_rev = -1
        self._raw_lock = threading.Lock()   # egyszerre egy nagy lekerdezes: a log-tar tobbi helye a riasztasi szabalyoke
        self._raw: dict[Any, tuple[float, Any]] = {}  # hours -> (monotonic, raw)  (a regex-teszt gyorsitotara)

    # ---- inditas
    def bootstrap(self) -> None:
        if self.store.revision_id("known") == 0:
            doc, author = None, "seed:default"
            path = core.CFG.get("KNOWN_FILE")
            if path and os.path.exists(path):
                try:
                    with open(path, encoding="utf-8") as f:
                        cand = json.load(f)
                    if not knownrules.validate_known(cand):
                        doc, author = cand, "seed:file"
                    else:
                        core.log(f"KNOWN_FILE ({path}) is invalid: the built-in default is used", event="config.known_file.invalid", level="warning")
                except (OSError, ValueError) as e:
                    core.log(f"KNOWN_FILE cannot be read: {e}", event="config.known_file.unreadable", level="warning")
            if doc is None:
                with open(DEFAULTS_FILE, encoding="utf-8") as f:
                    doc = json.load(f)
            self.store.put("known", doc, author, "initial configuration")
            core.log(f"known config loaded ({author})", event="config.known.loaded")
        self.sync()

    # ---- a konfig valtozasanak felvetele
    def sync(self) -> None:
        """Idempotens: csak akkor dolgozik, ha a verzio valtozott."""
        with self._lock:
            sid = self.store.revision_id("settings")
            settings_changed = sid != self._settings_rev
            if settings_changed:
                cur = self.store.current("settings")
                settings.apply(cur["content"] if cur else {})
                self._settings_rev = sid
            tid = self.store.revision_id("topology")
            if tid != self._topo_rev:
                cur = self.store.current("topology")
                core.TOPOLOGY = topology.Topology(cur["content"] if cur else {})
                self._topo_rev = tid
            rid = self.store.revision_id("rules")
            if rid != self._rules_rev or settings_changed:
                self._rules_rev = rid
                cur = self.store.current("rules")
                # a riasztasok bizonyiteka es sulyossagi plafonja a szabalybol jon (alertev.rule_of); alertname -> szabaly
                core.RULES = {r["id"]: rules.full(r) for r in ((cur["content"] or {}).get("rules", []) if cur else []) if isinstance(r, dict) and r.get("id")}
                rulesync.kick(self.store)      # kikapcsolt kiadasnal csak az allapotot frissiti ('off'); hatterszalban fut
            iid = self.store.revision_id("ingest")
            if iid != self._ing_rev:
                cur = self.store.current("ingest")
                ingest.set_active(cur["content"] if cur else {})
                self._ing_rev = iid
            mid = self.store.revision_id("maintenance")
            if mid != self._maint_rev:
                cur = self.store.current("maintenance")
                maintenance.set_active(cur["content"] if cur else {})
                self._maint_rev = mid
            kid = self.store.revision_id("known")
            if kid != self._known_rev:
                cur = self.store.current("known")
                self._known = knownrules.Known(data=cur["content"])
                self._known_rev = kid
                self._cover_findings()

    def _cover_findings(self) -> None:
        """Zajszabaly-valtozas utan a mar nyitott novelty-leletek kozul azokat, amelyekre MOST zajszabaly illeszkedik, lezarja
        (a detektor az uj leleteket mar szuri; a regi nyitottak kulonben a listan maradnanak). Csak a 'noise' talalat szamit
        (a snooze ideiglenes, az ismert ugy nem zaj). Hiba nem allithatja meg a szinkront."""
        try:
            rows = self.store.nov_findings("open", limit=500)
            ids = [r["id"] for r in rows if self._known.classify_idx(f"{r['host']} | {r['ident']} | {r['tmpl']}")[0] == "noise"]
            if ids:
                n = self.store.nov_dismiss_ids(ids, "system", f"{len(ids)} open finding(s) now covered by a noise rule")
                core.log(f"novelty: {n} open finding(s) closed (already covered by noise rules)", event="novelty.autoclose", closed=n)
        except Exception as e:  # noqa: BLE001
            core.log(f"novelty: closing covered findings failed: {type(e).__name__}: {e}", event="novelty.autoclose.failed", level="warning", error=type(e).__name__)

    def get_known(self) -> Any:
        self.sync()
        return self._known

    def changed(self) -> None:
        """Konfig-iras utan: azonnali felvetel + a hatterszal felebresztese."""
        self.sync()
        aiops.WAKE.set()

    # ---- regex-teszt: a nyers sorok gyorsitotarazva (a VictoriaLogs-lekerdezes lassabb, mint a regexek)
    def raw_rows(self, hours: float) -> Any:
        if not self._raw_lock.acquire(timeout=RAW_WAIT_S):
            raise TimeoutError("another log window query is still running")
        try:
            hit = self._raw.get(hours)
            if hit and time.monotonic() - hit[0] < 120:
                return hit[1]
            now = core.utcnow()
            raw = prefilter.collect_days(now - aiops.dt.timedelta(hours=hours), now)
            self._raw[hours] = (time.monotonic(), raw)
            return raw
        finally:
            self._raw_lock.release()
