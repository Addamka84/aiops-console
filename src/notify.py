"""Ertesites (P1/7, az aiops.py szetbontasa): mikor kell szolni (should_notify), az uzenet (build_notification), a kuldes
Pushoveren, tartalekkent a Home Assistant webhookon at (send_notification), es a teszt-ertesites (notify_test)."""
import datetime as dt
import html
import json
import urllib.error
import urllib.parse
import urllib.request
import zoneinfo
from typing import Any

import lifecycle
import metrics
from core import CFG, SEVERITIES, STATUS, iso, log, utcnow
from guards import LIST_SUMMARY_RX, max_severity
from prefilter import parse_ts

PUSHOVER_MAX_TITLE, PUSHOVER_MAX_MESSAGE = 250, 1024   # karakter, a Pushover API korlatai
CHANNEL_NAMES = {"pushover": "Pushover", "home_assistant": "Home Assistant"}
MARKS = {"critical": "🔴", "high": "🔴", "medium": "🟠", "low": "🔵", "info": "🔵"}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
MIN_SUMMARY = 280                                      # ennyi hely az osszefoglalonak akkor is marad, ha hosszu a felsorolas
NOT_CONFIGURED = "no notification channel is set (PUSHOVER_USER_KEY and PUSHOVER_TOKEN, or HA_WEBHOOK_URL)"


def should_notify(result: dict[str, Any]) -> bool:
    """Kell-e ertesitest kuldeni: digest a beallitas szerint, incidens csak a minimalis sulyossagtol."""
    if not channels():
        return False
    issues = result["issues"]
    if result["kind"] == "digest":
        mode = CFG["NOTIFY_DIGEST"]
        return mode == "always" or (mode == "issues" and bool(issues))
    if not issues:
        return False
    floor = CFG["NOTIFY_MIN_SEVERITY"] if CFG["NOTIFY_MIN_SEVERITY"] in SEVERITIES else "medium"
    return SEVERITIES.index(max_severity(issues)) >= SEVERITIES.index(floor)


def build_notification(result: dict[str, Any]) -> dict[str, Any]:
    """Az ertesites tartalma (a HA webhook JSON-ja): kind, severity, title, message (+ szamlalok). Rovid, telefonra szant szoveg."""
    issues = sorted(result["issues"], key=lambda i: -SEVERITIES.index(i["severity"]))
    sev = max_severity(issues)
    kind = result["kind"]
    title = f"AIOps {kind}: {sev}" if issues else f"AIOps {kind}: all clear"
    lines = [str(result.get("summary", "")).strip()]
    for i in issues[:4]:
        hosts = ", ".join([str(h) for h in i.get("hosts", [])][:3])
        lines.append(f"- [{i['severity']}] {i['title']}" + (f" ({hosts})" if hosts else ""))
    if len(issues) > 4:
        lines.append(f"... +{len(issues) - 4} more")
    message = "\n".join(l for l in lines if l)
    return {"kind": kind, "severity": sev, "title": title, "message": message[:700],
            "issue_count": len(issues), "all_clear": bool(result.get("all_clear")), "model": result.get("model"),
            "pushover": _pushover_text(result, issues)}


def _esc(text: Any, limit: int) -> str:
    """Egysoros, HTML-biztos szoveg, legfeljebb limit karakter (az entitasokkal egyutt); a vagas nem tor kette entitast."""
    raw = " ".join(str(text or "").split())
    if len(html.escape(raw)) <= limit:
        return html.escape(raw)
    out, used = [], 1                                  # 1: a zaro harom pont
    for ch in raw:
        e = html.escape(ch)
        if used + len(e) > limit:
            break
        out.append(e)
        used += len(e)
    return "".join(out).rstrip() + "…"


def _zone() -> dt.tzinfo:
    """Az uzenetek idozonaja (NOTIFY_TZ); ismeretlen nevnel UTC, mert az ertesites emiatt nem maradhat el."""
    name = CFG["NOTIFY_TZ"]
    if name and name != "UTC":
        try:
            return zoneinfo.ZoneInfo(name)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
            log("NOTIFY_TZ is not a known time zone, the messages use UTC", key="notify_tz", event="notify.tz.unknown", level="warning")
    return dt.timezone.utc


def _span(first: Any, last: Any) -> str:
    """Ket UTC-idobelyeg -> '24 Dec 07:40 – 25 Dec 07:20', egy napon belul '24 Dec 07:40 – 09:10', azonos percnel '24 Dec 09:26, once'.
    Ha a zona UTC, a szoveg ezt kiirja. Hianyzo idonel ures."""
    a, b = parse_ts(first), parse_ts(last)
    if a is None or b is None:
        return ""
    zone = _zone()
    a, b = (t.replace(tzinfo=dt.timezone.utc).astimezone(zone) for t in (a, b))
    day_a, day_b = (f"{t.day} {MONTHS[t.month - 1]}" for t in (a, b))
    utc = " UTC" if zone is dt.timezone.utc else ""
    if (day_a, f"{a:%H:%M}") == (day_b, f"{b:%H:%M}"):
        return f"{day_a} {a:%H:%M}{utc}, once"
    return f"{day_a} {a:%H:%M} – {'' if day_a == day_b else day_b + ' '}{b:%H:%M}{utc}"


def _when(i: dict[str, Any]) -> str:
    return ", ".join(p for p in (_span(i.get("first_seen"), i.get("last_seen")), "resolved" if i.get("status") == "resolved" else "") if p)


def _bullets(header: str, issues: list[dict[str, Any]], most: int, width: int, colour: bool) -> str:
    """Felkover fejlec es ugyenkent egy sor; a most feletti ugyekbol csak a darabszam latszik."""
    if not issues:
        return ""
    lines = [f"<b>{header}</b>"] if header else []
    for i in issues[:most]:
        named = str(i.get("title") or "").lower()      # amit a cim mar megnevez, azt nem ismeteljuk
        hosts = _esc(", ".join([str(h) for h in i.get("hosts") or [] if str(h).lower() not in named][:3]), width // 3)
        lines.append(f"{MARKS.get(str(i.get('severity')), '•') if colour else '•'} {_esc(i.get('title'), width)}" + (f" ({hosts})" if hosts else ""))
        when = _when(i) if colour else ""
        if when:
            lines.append(f"\u2003{when}")               # em-koz: a HTML nem vonja ossze, igy behuzas marad
    if len(issues) > most:
        lines.append(f"… +{len(issues) - most} more")
    return "\n".join(lines)


def _pushover_text(result: dict[str, Any], issues: list[dict[str, Any]]) -> dict[str, str]:
    """Tagolt uzenet a telefonra (2026-12-23, a felhasznalo kerese): a cimben szin, sulyossag es a hiba neve; a szovegben gep, osszefoglalo,
    idopontok, felsorolas. Ha az osszefoglalo csak a felsorolast ismetli (guards.consistent_summary), kimarad.
    Az orok megjegyzese ([guard: ...]) kimarad, a konzolon olvashato. issues: sulyossag szerint csokkeno sorrendben."""
    sev, kind = max_severity(issues), result["kind"]
    notes = "; ".join(result.get("guard_notes") or [])
    summary = str(result.get("summary") or "").replace(f"[guard: {notes}] ", "", 1)
    single = kind == "incident" and len(issues) == 1
    if issues and not single:
        summary = LIST_SUMMARY_RX.sub(lambda m: f"{m[1]}." if m[1] else "", summary).strip()
    times = _when(issues[0]) if single else _span(*(str(result.get("window") or "").split("..") + [""])[:2]) if kind == "digest" else ""
    if not issues:
        title = f"🟢 AIOps {kind}: all clear"
    elif kind == "incident":
        name = " ".join(str(issues[0]["title"]).split())
        title = f"{MARKS[sev]} {sev.upper()} · {name}" + (f" (+{len(issues) - 1})" if len(issues) > 1 else "")
    else:
        title = f"{MARKS[sev]} AIOps {kind}: {sev}"
    message = ""
    for width in (120, 90, 60, 40):                        # hosszu felsorolasnal rovidebb sorok, hogy az osszefoglalonak maradjon hely
        hosts = _esc(", ".join([str(h) for h in issues[0].get("hosts") or []][:3]), width) if single else ""
        head = "\n".join(l for l in (f"<b>Host:</b> {hosts}" if hosts else "", f"<b>{'Time' if single else 'Period'}:</b> {times}" if times else "") if l)
        blocks = ["" if single else _bullets("Issues:" if summary else "", issues, 4, width, True),
                  _bullets("Also seen, left to the daily digest:", result.get("side_issues") or [], 3, width, False)]
        room = PUSHOVER_MAX_MESSAGE - sum(len(b) + 2 for b in [head, *blocks] if b)
        body = _esc(summary, room)
        message = "\n\n".join(b for b in [head, body, *blocks] if b)
        if room >= MIN_SUMMARY or not body.endswith("…"):
            break
    return {"title": title, "message": message}


def channels() -> list[str]:
    """A beallitott csatornak, elsobbsegi sorrendben. A Pushoverhez mindket kulcs kell."""
    out = []
    if CFG["PUSHOVER_USER_KEY"] and CFG["PUSHOVER_TOKEN"]:
        out.append("pushover")
    if CFG["HA_WEBHOOK_URL"]:
        out.append("home_assistant")
    return out


def _pushover_request(payload: dict[str, Any]) -> urllib.request.Request:
    """Pushover-uzenet. Az 1-es es 2-es szint (csendes orak attorese, ismetles) szandekosan nincs: semmi nem ebreszthet (docs/pushover-terv.md)."""
    rich = payload.get("pushover") or {}               # tagolt valtozat; a regi, tarolt munkakban meg nincs
    title = str(rich.get("title") or payload.get("title") or "AIOps")[:PUSHOVER_MAX_TITLE]
    quiet = payload.get("kind") == "incident" and payload.get("severity") in ("info", "low")
    form = {"token": CFG["PUSHOVER_TOKEN"], "user": CFG["PUSHOVER_USER_KEY"], "title": title,
            "message": str(payload.get("message") or title)[:PUSHOVER_MAX_MESSAGE], "priority": "-1" if quiet else "0"}
    if rich.get("message"):
        form.update(message=rich["message"], html="1")   # mar a korlaton belul van; itt vagni nem szabad, a cimke torne
    return urllib.request.Request(CFG["PUSHOVER_API_URL"], data=urllib.parse.urlencode(form).encode("ascii"),
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})


def _ha_request(payload: dict[str, Any]) -> urllib.request.Request:
    plain = {k: v for k, v in payload.items() if k != "pushover"}
    return urllib.request.Request(CFG["HA_WEBHOOK_URL"], data=json.dumps(plain, ensure_ascii=False).encode("utf-8"),
                                  headers={"Content-Type": "application/json"})


def _deliver(channel: str, payload: dict[str, Any]) -> Exception | None:
    """Kuldes egy csatornan, legfeljebb 2 kiserlettel. -> None, ha atment, kulonben az utolso hiba.
    A Pushover 4xx valaszat nem ismeteljuk (IP-tiltast hozhat), mas hibaja utan legalabb 5 mp-et varunk (a Pushover API szabalyai)."""
    err: Exception | None = None
    for attempt in range(2):
        try:
            req = _pushover_request(payload) if channel == "pushover" else _ha_request(payload)
            with urllib.request.urlopen(req, timeout=CFG["NOTIFY_TIMEOUT"]) as r:
                body = r.read()
            if channel == "pushover" and json.loads(body).get("status") != 1:
                return ValueError("Pushover did not accept the message")
            return None
        except Exception as e:  # noqa: BLE001 - az ertesites hibaja nem erintheti a munkat
            err = e
            if channel == "pushover" and isinstance(e, urllib.error.HTTPError) and 400 <= e.code < 500:
                break
            if attempt == 0 and lifecycle.sleep(5 if channel == "pushover" else 1):
                break
    return err


def send_notification(payload: dict[str, Any]) -> bool:
    """Kuldes az elso mukodo csatornan: Pushover, tartalekkent a Home Assistant webhook. Sosem dob kivetelt. -> True/False"""
    kind, err = payload.get("kind"), None
    todo = channels()
    if not todo:
        return False
    for n, channel in enumerate(todo):
        err = _deliver(channel, payload)
        if err is None:
            STATUS["last_notify"] = {"ok": True, "at": iso(utcnow()), "kind": kind, "channel": channel}
            metrics.NOTIFICATIONS.inc(kind=kind or "", outcome="ok")
            log(f"notification sent ({CHANNEL_NAMES[channel]}): {kind} / {payload.get('severity')}", event="notify.sent",
                kind=kind, severity=payload.get("severity"), channel=channel)
            return True
        if n + 1 < len(todo):
            log(f"{CHANNEL_NAMES[channel]} failed, trying {CHANNEL_NAMES[todo[n + 1]]}: {type(err).__name__}: {err}", key="notify_fallback",
                event="notify.fallback", level="warning", error=type(err).__name__, channel=channel)
    STATUS["last_notify"] = {"ok": False, "at": iso(utcnow()), "kind": kind, "channel": todo[-1], "error": type(err).__name__}
    metrics.NOTIFICATIONS.inc(kind=kind or "", outcome="error")
    log(f"notification failed: {type(err).__name__}: {err}", key="notify_fail", event="notify.failed", level="error", error=type(err).__name__)
    return False


def notify_test() -> bool:
    """Teszt-ertesites az elso beallitott csatornan. -> True ha elment."""
    todo = channels()
    if not todo:
        log(NOT_CONFIGURED, event="notify.not_configured", level="warning")
        return False
    return send_notification({"kind": "test", "severity": "info", "title": "AIOps test",
                              "message": f"The AIOps notification chain works (aiops -> {CHANNEL_NAMES[todo[0]]} -> phone).",
                              "issue_count": 0, "all_clear": True, "model": CFG["MODEL"]})
