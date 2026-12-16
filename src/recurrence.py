"""Ismetlodo incidensek (2.1): ugyanaz a riasztas napokon at ujra tuzel (pl. egy ejszakai job hibaja, egy tablet WiFi-je), es
mindig uj incidens nyilt, uj modellhivassal. 2026-12-14: 14 nap alatt 87 incidensbol 54 egy MEG NYITOTT incidens ismetlese volt.

Ismetles: az uj incidens minden ismetlodes-kulcsa (item_key: a riasztas neve + az azonosito cimkek, pl. a Kuma-monitor, a gep, az
alkalmazas) szerepel egy korabbi incidensben, amely RECUR_WINDOW_D napon belul
nyilt, es nincs lezarva (open vagy acknowledged).
RECUR_MODE:
  fold (alap): nincs uj incidens, nincs modellhivas, nincs ertesites; a korabbi incidens idovonalara 'recurrence' bejegyzes kerul
               (a konzol listajan: elofordulasok szama, utolso idopont).
  link:        uj incidens (elemzessel), a korabbira mutato hivatkozassal (recurs_of), es a korabbin is bejegyzes.
  off:         a regi viselkedes.
Ha a korabbi incidens le van zarva, uj incidens nyilik a hivatkozassal (visszatert hiba). Barmilyen hiba eseten (tar, VictoriaLogs)
uj incidens nyilik: az ismetles-felismeres soha nem nyelhet el riasztast."""
import json
from collections.abc import Iterable
from typing import Any

import vlogs

MODES = ("off", "link", "fold")
LOOKUP_LIMIT = 1000
ID_LABELS = ("monitor", "host", "SYSLOG_IDENTIFIER", "appname", "root", "mountpoint", "device")


def item_key(item: dict[str, Any]) -> str:
    """Egy riasztas-elem ismetlodes-kulcsa: a riasztas neve + az azonosito cimkek (alertev.alert_labels szurt halmaza; tobb riasztasu
    csoportnal az unio). A korabbi alertname|alert_root kulcs keves volt: a Kuma-riasztasoknal ures a root, igy minden monitor (tablet,
    jatekszerver, NAS) ugyanazt a kulcsot kapta (2026-12-15, alpha.8)."""
    labs = [lab for lab in item.get("alert_labels") or [] if isinstance(lab, dict)]
    name = next((str(lab["alertname"]) for lab in labs if lab.get("alertname")), "") or str(item.get("key", "")).split("|", 1)[0]
    ids = sorted({f"{k}={lab[k]}" for lab in labs for k in ID_LABELS if lab.get(k)})
    root = str(item.get("key", "")).split("|", 1)[1] if "|" in str(item.get("key", "")) else ""
    if root and f"root={root}" not in ids:
        ids.append(f"root={root}")
    return name + "|" + ",".join(ids)


def find_parent(keys: Iterable[str], window_d: int) -> dict[str, Any] | None:
    """A legutobbi incidens RECUR_WINDOW_D napon belul, amelynek ismetlodes-kulcsai kozt az osszes megadott kulcs ott van.
    -> {"id", "time"} vagy None. VictoriaLogs-hiba: kivetel (a hivo uj incidenst nyit). Csak a recur_key mezovel irt fejek szamitanak
    (az alpha.8 durva kulcsai nem)."""
    ks = {k for k in keys if k}
    if not ks:
        return None
    rows = vlogs.vl_query(f"_time:{int(window_d)}d pipeline:ai kind:incident recur_key:* "
                          f"| sort by (_time desc) | fields _time, id, recur_key, recur_keys | limit {LOOKUP_LIMIT}", timeout=10)
    for r in rows:
        try:
            have = set(json.loads(r.get("recur_keys") or "[]"))
        except ValueError:
            have = set()
        have.add(str(r.get("recur_key", "")))
        if ks <= have and r.get("id"):
            return {"id": str(r["id"]), "time": str(r.get("_time", ""))}
    return None


def decide(mode: str, parent: dict[str, Any] | None, parent_state: str | None) -> str:
    """-> 'new' (uj incidens, hivatkozas nelkul) | 'fold' | 'link' | 'reopened' (uj incidens, a lezart korabbira hivatkozva)."""
    if mode not in ("link", "fold") or parent is None:
        return "new"
    if parent_state == "resolved":
        return "reopened"
    return mode


def record(store: Any, parent: str, key: str, text: str, mode: str) -> int:
    """Az ismetles rogzitese a korabbi incidens idovonalan (mode: fold | link). -> az elofordulasok szama az eredetivel egyutt."""
    body: dict[str, Any] = {"alert_key": key, "alert": text[:300], "mode": mode}
    return int(store.inc_add_recurrence(parent, body))
