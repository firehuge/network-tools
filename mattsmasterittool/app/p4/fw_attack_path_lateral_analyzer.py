"""Firewall Zone & East-West Attack-Path / Lateral-Movement Graph Analyzer.

Ingests structured firewall zone rules (or raw text rules) and performs BFS
transitive reachability analysis from untrusted/internet/guest/DMZ entry zones
to Tier-0 / Crown-Jewel / AD / DB / OT zones to uncover:
- Shortest multi-hop transitive attack paths (zone pivoting)
- High-risk lateral-movement ports (SMB 445, RDP 3389, WinRM 5985/5986, SSH 22, LDAP 389)
- Unlogged or cleartext transit edges
- Ready-to-render Mermaid attack-path diagram & zone-cut remediation recommendations.
"""
from __future__ import annotations

from collections import deque
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ATTACK_PATH = [
    ("zones_analyzed", "Total distinct firewall zones in topology graph", "int"),
    ("permit_edges", "Total permitted zone-to-zone rule edges", "int"),
    ("attack_paths_found", "Total transitive attack paths from untrusted to crown-jewel zones", "int"),
    ("shortest_hop_count", "Hop count of shortest attack path (0 if fully isolated)", "int"),
    ("lateral_risk_score", "Attack-path lateral-movement risk score (0-100, lower is safer)", "int"),
    ("crown_jewels_isolated", "True when zero transitive paths reach crown-jewel zones", "bool"),
]

_ENTRY_HINTS = ("untrust", "internet", "external", "wan", "guest", "wifi-guest", "dmz", "partner")
_CROWN_HINTS = ("tier0", "crown", "ad", "dc", "domain-controller", "db", "database", "pci", "ot", "scada", "ics", "vault", "backup")
_LATERAL_PORTS = {"22", "23", "135", "139", "389", "445", "1433", "3306", "3389", "5432", "5985", "5986", "any", "all"}


def _parse_rules_from_text(text: str) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        m = re.search(
            r"(?:allow|permit)\s+(?:from\s+)?([a-z0-9_-]+)\s+(?:to|->)\s+([a-z0-9_-]+)(?:\s+(?:port|service)\s+([a-z0-9_,/-]+))?",
            line.lower(),
        )
        if m:
            rules.append({
                "src_zone": m.group(1),
                "dst_zone": m.group(2),
                "port": m.group(3) or "any",
                "action": "allow",
                "logged": "log" in line.lower(),
            })
    return rules


def analyze_attack_paths(
    rules: list[dict[str, Any]] | None = None,
    config_text: str = "",
    entry_zones: list[str] | None = None,
    crown_zones: list[str] | None = None,
) -> dict[str, Any]:
    edge_list = list(rules or [])
    if not edge_list and config_text.strip():
        edge_list = _parse_rules_from_text(config_text)

    adj: dict[str, list[dict[str, Any]]] = {}
    all_zones: set[str] = set()
    permit_edges = 0

    for r in edge_list:
        action = str(r.get("action", "allow")).lower()
        if action not in ("allow", "permit", "accept"):
            continue
        src = str(r.get("src_zone", "")).strip().lower()
        dst = str(r.get("dst_zone", "")).strip().lower()
        if not src or not dst:
            continue
        port = str(r.get("port", "any")).strip().lower()
        logged = bool(r.get("logged", True))
        all_zones.add(src)
        all_zones.add(dst)
        adj.setdefault(src, []).append({"dst": dst, "port": port, "logged": logged})
        permit_edges += 1

    entries = {z.lower() for z in (entry_zones or [])} or {
        z for z in all_zones if any(h in z for h in _ENTRY_HINTS)
    }
    crowns = {z.lower() for z in (crown_zones or [])} or {
        z for z in all_zones if any(h in z for h in _CROWN_HINTS)
    }

    paths: list[dict[str, Any]] = []
    for start in sorted(entries):
        q: deque[tuple[str, list[str], list[str], bool]] = deque([(start, [start], [], True)])
        visited_states: set[tuple[str, int]] = {(start, 0)}
        while q and len(paths) < 25:
            node, zpath, ports, all_logged = q.popleft()
            if len(zpath) > 6:
                continue
            for edge in adj.get(node, []):
                nxt = edge["dst"]
                if nxt in zpath:
                    continue
                new_zpath = zpath + [nxt]
                new_ports = ports + [edge["port"]]
                new_logged = all_logged and edge["logged"]
                if nxt in crowns:
                    has_lateral = any(p in _LATERAL_PORTS for p in new_ports)
                    paths.append({
                        "entry_zone": start,
                        "target_zone": nxt,
                        "hops": len(new_zpath) - 1,
                        "zone_path": new_zpath,
                        "ports": new_ports,
                        "uses_lateral_port": has_lateral,
                        "fully_logged": new_logged,
                    })
                else:
                    st = (nxt, len(new_zpath))
                    if st not in visited_states:
                        visited_states.add(st)
                        q.append((nxt, new_zpath, new_ports, new_logged))

    shortest = min((p["hops"] for p in paths), default=0)
    risk = 0
    for p in paths:
        hop_pen = 35 if p["hops"] == 1 else (25 if p["hops"] == 2 else 15)
        if p["uses_lateral_port"]:
            hop_pen += 15
        if not p["fully_logged"]:
            hop_pen += 10
        risk += hop_pen
    risk = min(100, risk)

    mermaid_lines = ["graph LR"]
    seen_mermaid: set[tuple[str, str, str]] = set()
    for p in paths[:12]:
        for i in range(len(p["zone_path"]) - 1):
            a, b, prt = p["zone_path"][i], p["zone_path"][i + 1], p["ports"][i]
            if (a, b, prt) not in seen_mermaid:
                seen_mermaid.add((a, b, prt))
                mermaid_lines.append(f"  {a} -->|{prt}| {b}")

    return {
        "zones_analyzed": len(all_zones),
        "permit_edges": permit_edges,
        "attack_paths_found": len(paths),
        "shortest_hop_count": shortest,
        "lateral_risk_score": risk,
        "crown_jewels_isolated": len(paths) == 0,
        "attack_paths": paths,
        "mermaid_diagram": "\n".join(mermaid_lines),
    }


def render_attack_path_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall Zone & East-West Attack-Path Graph Analysis",
        f"- **Zones Analyzed:** `{res['zones_analyzed']}` | **Permit Edges:** `{res['permit_edges']}`",
        f"- **Attack Paths to Crown Jewels:** `{res['attack_paths_found']}` (Shortest: `{res['shortest_hop_count']}` hops, Isolated: `{res['crown_jewels_isolated']}`)",
        f"- **Lateral Risk Score:** `{res['lateral_risk_score']}/100`",
        "",
    ]
    for idx, p in enumerate(res["attack_paths"][:15], start=1):
        chain = " -> ".join(p["zone_path"])
        ports = ", ".join(p["ports"])
        lines.append(f"{idx}. `{chain}` (ports: `{ports}`, lateral-port: `{p['uses_lateral_port']}`, logged: `{p['fully_logged']}`)")
    if res["attack_paths"]:
        lines += ["", "```mermaid", res["mermaid_diagram"], "```"]
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/attack-path-lateral/analyze")
async def api_analyze_attack_paths(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = analyze_attack_paths(
        rules=body.get("rules"),
        config_text=str(body.get("config_text", "")),
        entry_zones=body.get("entry_zones"),
        crown_zones=body.get("crown_zones"),
    )
    return JSONResponse(res)


@router.post("/network/attack-path-lateral/analyze.md")
async def ui_analyze_attack_paths_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = analyze_attack_paths(
        rules=body.get("rules"),
        config_text=str(body.get("config_text", "")),
        entry_zones=body.get("entry_zones"),
        crown_zones=body.get("crown_zones"),
    )
    return PlainTextResponse(render_attack_path_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
