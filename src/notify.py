"""Ertesites (P1/7, az aiops.py szetbontasa): mikor kell szolni (should_notify), az uzenet (build_notification), a kuldes a
Home Assistant webhookon at idokorlattal es ujraprobalassal (send_notification), es a teszt-ertesites (notify_test)."""
import json
import urllib.parse
import urllib.request
from typing import Any

import lifecycle
import metrics
from core import CFG, SEVERITIES, STATUS, iso, log, utcnow
from guards import max_severity


def should_notify(result: dict[str, Any]) -> bool:
    """Kell-e ertesitest kuldeni: digest a beallitas szerint, incidens csak a minimalis sulyossagtol."""
    if not CFG["HA_WEBHOOK_URL"]:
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
    """A HA webhook JSON-ja: kind, severity, title, message (+ szamlalok). Rovid, telefonra szant szoveg."""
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


def send_notification(payload: dict[str, Any]) -> bool:
    """POST a HA webhookra, rovid timeouttal, 2 kiserlettel. Sosem dob kivetelt. -> True/False"""
    url = CFG["HA_WEBHOOK_URL"]
    if not url:
        return False
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    err = None
    for attempt in range(2):
        try:
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=CFG["NOTIFY_TIMEOUT"]) as r:
                r.read()
            STATUS["last_notify"] = {"ok": True, "at": iso(utcnow()), "kind": payload.get("kind")}
            metrics.NOTIFICATIONS.inc(kind=payload.get("kind") or "", outcome="ok")
            log(f"notification sent (HA webhook): {payload.get('kind')} / {payload.get('severity')}", event="notify.sent",
                kind=payload.get("kind"), severity=payload.get("severity"))
            return True
        except Exception as e:  # noqa: BLE001 - az ertesites hibaja nem erintheti a munkat
            err = e
            if lifecycle.sleep(1):
                break
    STATUS["last_notify"] = {"ok": False, "at": iso(utcnow()), "kind": payload.get("kind"), "error": type(err).__name__}
    metrics.NOTIFICATIONS.inc(kind=payload.get("kind") or "", outcome="error")
    log(f"notification failed: {type(err).__name__}: {err}", key="notify_fail", event="notify.failed", level="error", error=type(err).__name__)
    return False


def notify_test() -> bool:
    """Teszt-ertesites a HA webhookon at. -> True ha elment."""
    if not CFG["HA_WEBHOOK_URL"]:
        log("HA_WEBHOOK_URL is not set", event="notify.not_configured", level="warning")
        return False
    return send_notification({"kind": "test", "severity": "info", "title": "AIOps test",
                              "message": "The AIOps notification chain works (aiops -> Home Assistant -> phone).",
                              "issue_count": 0, "all_clear": True, "model": CFG["MODEL"]})
