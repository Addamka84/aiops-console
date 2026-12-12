"""Incidens-eletut fa (2.1): a riasztasok, az ugyek es a gyokerok-hipotezis eszkozei a topologia szerint fába rendezve.

A fa a MAI topologiabol szamolodik (a tarolt incidens csak a riasztas-szovegeket, az ugyeket es a gyoker-hipotezist orzi), ezert egy azota
torolt vagy atnevezett eszkoz hianyozhat belole; a UI ezt jelzi. Szerepek:
  root      a korrelacio gyokerok-hipotezise (ha volt)
  alert     eszkoz, amelyre riasztas jott
  issue     eszkoz, amelyet csak a triazs ugyei neveznek meg
  impacted  a gyoker alatti (tole fuggo) eszkoz riasztas es ugy nelkul: lehetseges hatas, nem megfigyeles
A szulo a legkozelebbi felsobb (topo_up) eszkoz a fa csomopontjai kozul; ha nincs ilyen, a csomopont felso szintu (fuggetlen eredet).
"""
from collections.abc import Iterable, Sequence
from typing import Any

import correlation

MAX_IMPACTED = 10        # ennyi lehetseges hatas-csomopont (riasztas nelkul) jelenik meg; a tobbi csak szamkent
IMPACTED_DEPTH = 2


def build(topo: Any, alerts: Sequence[str], issues: Iterable[dict[str, Any]], root_hint: str = "") -> dict[str, Any]:
    """-> {"root", "nodes": [{id, name, kind, role, parent, depth, alerts, issues}], "unmatched_alerts", "impacted_more"}.
    A nodes DFS-sorrendben (szulo a gyermekei elott), a gyoker elol."""
    out: dict[str, Any] = {"root": None, "nodes": [], "unmatched_alerts": [], "impacted_more": 0}
    if not topo:
        out["unmatched_alerts"] = list(alerts)
        return out
    nodes: dict[str, dict[str, Any]] = {}

    def node(aid: str, role: str) -> dict[str, Any]:
        if aid not in nodes:
            a = topo.assets.get(aid) or {}
            nodes[aid] = {"id": aid, "name": a.get("name") or aid, "kind": a.get("kind", ""), "role": role, "alerts": [], "issues": []}
        return nodes[aid]

    for t in alerts:
        cis = topo.match([t], limit=3)
        if not cis:
            out["unmatched_alerts"].append(t)
            continue
        node(cis[0], "alert")["alerts"].append(t)
        for c in cis[1:]:
            node(c, "alert")
    for i in issues:
        hosts = [c for c in (topo.find(h) for h in i.get("hosts", [])) if c]
        named = topo.match([str(i.get("title", ""))], limit=3)
        cis = [c for c in named if c in hosts] or hosts or named[:1]      # a cimben megnevezett host az elso (pl. "... on homesrv")
        if cis:
            node(cis[0], "issue")["issues"].append({"title": i.get("title", ""), "severity": i.get("severity", "")})
    root = topo.find(root_hint) if root_hint else None
    if root:
        node(root, "root")["role"] = "root"
        out["root"] = root
        down = correlation.topo_down(topo, root, IMPACTED_DEPTH)
        extra = [c for c, _ in sorted(down.items(), key=lambda kv: (kv[1], kv[0])) if c not in nodes]
        for c in extra[:MAX_IMPACTED]:
            node(c, "impacted")
        out["impacted_more"] = max(0, len(extra) - MAX_IMPACTED)
    for aid, n in nodes.items():
        ups = correlation.topo_up(topo, aid)
        host = (topo.assets.get(aid) or {}).get("runs_on")      # azonos tavolsagnal a futtato host a szulo (homenas2 -> homesrv3 -> plex)
        cand = [(d, c != host, c) for c, d in ups.items() if c in nodes and c != aid]
        n["parent"] = min(cand)[2] if cand and aid != root else None   # a gyoker-hipotezis mindig felso szintu (felette csak kulon eredet lehet)
    kids: dict[str | None, list[str]] = {}
    for aid, n in nodes.items():
        kids.setdefault(n["parent"], []).append(aid)
    order = {"root": 0, "alert": 1, "issue": 2, "impacted": 3}
    seen: set[str] = set()

    def walk(aid: str, depth: int) -> None:
        if aid in seen:              # vedelem a topologia esetleges kore ellen
            return
        seen.add(aid)
        out["nodes"].append(dict(nodes[aid], depth=depth))
        for k in sorted(kids.get(aid, []), key=lambda c: (order[nodes[c]["role"]], nodes[c]["name"])):
            walk(k, depth + 1)
    for top in sorted(kids.get(None, []), key=lambda c: (c != root, order[nodes[c]["role"]], nodes[c]["name"])):
        walk(top, 0)
    for aid in nodes:                # korben levo (szulo nelkul el nem ert) csomopontok: felso szintre
        if aid not in seen:
            nodes[aid]["parent"] = None
            walk(aid, 0)
    return out
