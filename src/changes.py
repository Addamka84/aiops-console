"""Tervezett valtoztatasok jelei (2.1): ujra letrehozott konteinerek a konteinernaplokbol (Vector docker_logs: container_created_at).
Egy Portainer-stackfrissites vagy ujratelepites ujra letrehozza a konteinereket; ez a mezo valtozik (a sima ujrainditas nem).

Ket felhasznalas:
1. Az incidens-elemzes kap egy "Recent changes" szakaszt (CHANGE_CONTEXT, CHANGE_WINDOW_MIN): mely gepen, mikor, mely konteinerek
   jottek letre ujra a riasztas elott. A modell ebbol tudja, hogy a riasztas egy frissites mellekhatasa lehet.
2. A naplogyujto lanc sajat ujrainditasa (PIPELINE_CONTAINERS, alapbol a logstack) utan PIPELINE_QUIET_MIN percig a naplotovabbitas
   tunetei (journal-upload / rsyslog hiba, Gap* / *Silent riasztas) nem nyitnak incidenst, csak naplozodnak (2026-12-14: a logstack
   frissitese 13:29-kor egy hamis "Log Aggregation Failure" incidenst szult).
Home Assistant OS (2.1.0-alpha.13): a bovitmenyek (appok) es a Core nem a Vectoron at futo konteinerek, ezert a Supervisor naplojabol
(appname hassio_supervisor) jon a valtozas: bovitmenyfrissites ("Updating image A:v1 to A:v2"), Core-frissites ("Updating Home Assistant
to version") es Core-ujrainditas ("Restarting homeassistant"). A sima bovitmenyinditas nem valtozas (a watchdog is ezt naplozza, pl. egy
osszeomlasi hurokban).
Hiba eseten (VictoriaLogs nem valaszol) nincs szakasz es nincs elnyomas: a riasztas a szokasos uton megy."""
import datetime as dt
import re
from typing import Any

import vlogs
from core import CFG, iso

PROMPT_EXTRA = """
A "Recent changes" section lists changes shortly before the alert: containers that were recreated (a stack update or redeploy), and Home Assistant app updates, Core updates and Core restarts. Alerts about those services, about log shipping to them, or about the hosts and services that depend on them in the minutes after the change are most likely a side effect of the change: say so in the summary and do not rate them above low unless the evidence shows the problem continued after the change completed. A change does not explain alerts of unrelated hosts or services."""

PIPELINE_IDS = ("systemd-journal-upload", "rsyslogd", "rsyslog", "vector")
_TS_RX = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
SUPERVISOR_APP = "hassio_supervisor"
_HA_UPDATE_RX = re.compile(r"\[supervisor\.docker\.app\] Updating image (\S+):(\S+) to (\S+):(\S+)")
_HA_CORE_RX = re.compile(r"\[supervisor\.homeassistant\.core\] Updating Home Assistant to version (\S+)")
_HA_RESTART_RX = re.compile(r"\[supervisor\.docker\.manager\] Restarting homeassistant\b")


def _ts(s: Any) -> dt.datetime | None:
    m = _TS_RX.match(str(s or ""))
    if not m:
        return None
    return dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)


def recent(t: dt.datetime, minutes: int) -> list[dict[str, Any]]:
    """A t elotti `minutes` percben ujra letrehozott konteinerek valtozasonkent (gep + 2 percen beluli letrehozasok):
    [{"host", "at" (a legkorabbi), "containers"}], idorendben.
    Csak a naplot is iro konteinerek latszanak. VictoriaLogs-hiba: OSError / ValueError."""
    since = t - dt.timedelta(minutes=minutes)
    t0, t1 = iso(since - dt.timedelta(minutes=2)), iso(t + dt.timedelta(minutes=1))
    rows = vlogs.vl_query(f"_time:[{t0}, {t1}] container_name:* | stats by (host, container_name, container_created_at) count() n | limit 2000",
                          timeout=10)
    found: list[tuple[str, dt.datetime, str]] = []
    for r in rows:
        c = _ts(r.get("container_created_at"))
        if c is not None and since <= c <= t:
            found.append((str(r.get("host") or "?"), c, str(r.get("container_name") or "?")))
    found.extend(x for x in ha_changes(t0, t1) if since <= x[1] <= t)
    # Egy valtozas = egy gep konteinerei, amelyek egymastol legfeljebb 2 percen belul jottek letre (egy stackfrissites)
    out: list[dict[str, Any]] = []
    for h, c, name in sorted(found, key=lambda x: (x[0], x[1])):
        last = out[-1] if out and out[-1]["host"] == h else None
        if last is not None and c - last["_end"] <= dt.timedelta(minutes=2):
            last["_end"] = c
            last["containers"].add(name)
        else:
            out.append({"host": h, "at": c, "_end": c, "containers": {name}})
    return [{"host": e["host"], "at": iso(e["at"]), "containers": sorted(e["containers"])[:20]} for e in sorted(out, key=lambda x: x["at"])]


def _app_name(image: str) -> str:
    """ghcr.io/esphome/esphome-hassio -> esphome-hassio; 9d859788/aarch64-addon-strimmer -> strimmer;
    ghcr.io/music-assistant/server -> music-assistant/server (az altalanos nevhez a tulajdonos is kell)."""
    parts = image.split("/")
    name = re.sub(r"^(aarch64|amd64|armv7|armhf|i386)-addon-", "", parts[-1])
    if name in ("server", "app", "addon", "core", "main") and len(parts) > 1:
        name = parts[-2] + "/" + name
    return name[:60]


def ha_changes(t0: str, t1: str) -> list[tuple[str, dt.datetime, str]]:
    """Home Assistant OS valtozasai a Supervisor naplojabol: [(gep, ido, leiras)]. Hiba: ures lista (a konteneres resz megmarad)."""
    q = (f'_time:[{t0}, {t1}] appname:={SUPERVISOR_APP} ("Updating image" OR "Updating Home Assistant to version" OR '
         f'"Restarting homeassistant") | fields _time, host, _msg | limit 200')
    try:
        rows = vlogs.vl_query(q, timeout=10)
    except (OSError, ValueError):
        return []
    out: list[tuple[str, dt.datetime, str]] = []
    for r in rows:
        at = _ts(r.get("_time"))
        if at is None:
            continue
        msg = str(r.get("_msg", ""))
        label = ""
        m = _HA_UPDATE_RX.search(msg)
        if m and not m.group(3).endswith("-homeassistant"):    # a Core kepe: a "Updating Home Assistant to version" sor irja le
            label = f"app update {_app_name(m.group(3))} {m.group(2)[:20]} -> {m.group(4)[:20]}"
        elif (m2 := _HA_CORE_RX.search(msg)):
            label = f"Home Assistant Core update to {m2.group(1)[:20]}"
        elif _HA_RESTART_RX.search(msg):
            label = "Home Assistant Core restart"
        host = str(r.get("host") or "homeassistant")
        if label and not any(h == host and x == label for h, _, x in out):   # a Supervisor egy frissitest tobbszor is naplozhat
            out.append((host, at, label))
    return out


def describe(changes: list[dict[str, Any]], t: dt.datetime) -> list[str]:
    lines = ["== Recent changes (before the alert: recreated containers, e.g. a stack update, and Home Assistant app/Core updates and restarts):"]
    for c in changes:
        at = _ts(c["at"]) or t
        lines.append(f"- {c['host']} {c['at'][11:16]} UTC ({max(0, int((t - at).total_seconds()) // 60)} min before the alert): "
                     + ", ".join(c["containers"]))
    return lines


def context(t: dt.datetime) -> dict[str, Any] | None:
    """Az incidens valtozas-kontextusa -> {"changes", "lines"} vagy None (kikapcsolva, nincs valtozas, hiba)."""
    if CFG.get("CHANGE_CONTEXT", "on") != "on":
        return None
    try:
        ch = recent(t, int(CFG.get("CHANGE_WINDOW_MIN", 30)))
    except Exception:  # noqa: BLE001 - a valtozas-kontextus hibaja nem ronthatja el az elemzest
        return None
    if not ch:
        return None
    return {"changes": ch, "lines": describe(ch, t)}


def pipeline_containers() -> set[str]:
    return {x.strip() for x in str(CFG.get("PIPELINE_CONTAINERS", "")).split(",") if x.strip()}


def is_pipeline_symptom(text: str, labels: list[dict[str, Any]] | None) -> bool:
    """A naplotovabbitas tunete-e a riasztas: a gyujto kiesesere jellemzo riasztasnev vagy forras (journal-upload, rsyslog, vector)."""
    for lab in labels or []:
        name = str(lab.get("alertname", ""))
        if name.startswith("Gap") or name.endswith("Silent"):
            return True
        if str(lab.get("SYSLOG_IDENTIFIER", "")).lower() in PIPELINE_IDS or str(lab.get("appname", "")).lower() in PIPELINE_IDS:
            return True
    low = text.lower()
    return any(k in low for k in ("journal-upload", "rsyslog", "omfwd"))


def pipeline_restart(t: dt.datetime) -> dict[str, Any] | None:
    """A naplogyujto lanc valamelyik konteinere PIPELINE_QUIET_MIN percen belul ujra letrejott-e -> a valtozas vagy None.
    Kikapcsolva (0 perc / ures lista) es hibanal None."""
    minutes = int(CFG.get("PIPELINE_QUIET_MIN", 0) or 0)
    names = pipeline_containers()
    if minutes <= 0 or not names:
        return None
    try:
        ch = recent(t, minutes)
    except (OSError, ValueError):
        return None
    for c in ch:
        hit = [x for x in c["containers"] if x in names]
        if hit:
            return {"host": c["host"], "at": c["at"], "containers": hit}
    return None
