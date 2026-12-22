"""Ertesites (P1/7, az aiops.py szetbontasa): mikor kell szolni (should_notify), az uzenet (build_notification), a kuldes
Pushoveren, tartalekkent a Home Assistant webhookon at (send_notification), es a teszt-ertesites (notify_test)."""
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import lifecycle
import metrics
from core import CFG, SEVERITIES, STATUS, iso, log, utcnow
from guards import max_severity

PUSHOVER_MAX_TITLE, PUSHOVER_MAX_MESSAGE = 250, 1024   # karakter, a Pushover API korlatai
CHANNEL_NAMES = {"pushover": "Pushover", "home_assistant": "Home Assistant"}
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
            "issue_count": len(issues), "all_clear": bool(result.get("all_clear")), "model": result.get("model")}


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
    title = str(payload.get("title") or "AIOps")[:PUSHOVER_MAX_TITLE]
    quiet = payload.get("kind") == "incident" and payload.get("severity") in ("info", "low")
    form = {"token": CFG["PUSHOVER_TOKEN"], "user": CFG["PUSHOVER_USER_KEY"], "title": title,
            "message": str(payload.get("message") or title)[:PUSHOVER_MAX_MESSAGE], "priority": "-1" if quiet else "0"}
    return urllib.request.Request(CFG["PUSHOVER_API_URL"], data=urllib.parse.urlencode(form).encode("ascii"),
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})


def _ha_request(payload: dict[str, Any]) -> urllib.request.Request:
    return urllib.request.Request(CFG["HA_WEBHOOK_URL"], data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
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
