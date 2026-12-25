"""Perimeter DDoS, SYN-Flood, UDP-Amplification & BGP FlowSpec Scrubbing Auditor.

Audits perimeter edge firewalls and upstream DDoS mitigation profiles against
NIST SC-5 (Denial-of-Service Protection) and CISA DDoS Guidance for:
- Missing SYN-cookie / SYN-proxy flood protection
- Missing UDP amplification rate-limiting (DNS/NTP/SSDP/CLDAP/Memcached)
- Missing BGP FlowSpec / RTBH automated mitigation or upstream scrubbing center
- Insufficient scrubbing headroom (< 3x peak baseline bandwidth).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DDOS_SCRUBBING = [
    ("edges_evaluated", "Total perimeter edge profiles audited", "int"),
    ("ddos_resilience_score", "Perimeter DDoS & scrubbing resilience score (0-100)", "int"),
    ("missing_syn_protection", "Edges lacking SYN-cookie/SYN-proxy flood defense", "int"),
    ("missing_flowspec_scrubbing", "Edges lacking BGP FlowSpec/RTBH or upstream scrubbing", "int"),
    ("underprovisioned_edges", "Edges with < 3x scrubbing capacity headroom over peak baseline", "int"),
    ("ddos_ready", "True when score >= 85 and zero missing SYN/scrubbing criticals", "bool"),
]


def audit_ddos_scrubbing(edges: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(edges or [])
    findings: list[dict[str, Any]] = []
    no_syn = 0
    no_scrub = 0
    underprov = 0
    penalties = 0

    for e in items:
        name = str(e.get("name", "unnamed-edge"))
        syn = bool(e.get("syn_cookies_enabled", False))
        udp_rl = bool(e.get("udp_amp_rate_limit", False))
        flowspec = bool(e.get("bgp_flowspec_or_rtbh", False))
        provider = str(e.get("scrubbing_provider", "")).strip()
        cap = float(e.get("capacity_gbps", 0))
        peak = max(0.1, float(e.get("peak_baseline_gbps", 1.0)))

        issues: list[str] = []
        sev = "low"

        if not syn:
            no_syn += 1
            penalties += 25
            sev = "critical"
            issues.append("SYN-cookie / SYN-proxy flood protection disabled (NIST SC-5)")
        if not flowspec and not provider:
            no_scrub += 1
            penalties += 25
            sev = "critical"
            issues.append("No BGP FlowSpec/RTBH or upstream DDoS scrubbing provider configured")
        if not udp_rl:
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("UDP amplification rate-limiting (DNS/NTP/SSDP) missing")
        if cap < peak * 3.0:
            underprov += 1
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append(f"Scrubbing capacity ({cap:.1f} Gbps) is < 3x peak baseline ({peak:.1f} Gbps)")

        if issues:
            findings.append({"edge": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "edges_evaluated": len(items),
        "ddos_resilience_score": score,
        "missing_syn_protection": no_syn,
        "missing_flowspec_scrubbing": no_scrub,
        "underprovisioned_edges": underprov,
        "ddos_ready": score >= 85 and no_syn == 0 and no_scrub == 0,
        "findings": findings,
    }


def render_ddos_scrubbing_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Perimeter DDoS & BGP FlowSpec Scrubbing Resilience Audit",
        f"- **Edges Audited:** `{res['edges_evaluated']}` | **Resilience Score:** `{res['ddos_resilience_score']}/100` (Ready: `{res['ddos_ready']}`)",
        f"- **Missing SYN Defense:** `{res['missing_syn_protection']}` | **Missing Scrubbing:** `{res['missing_flowspec_scrubbing']}` | **Underprovisioned:** `{res['underprovisioned_edges']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['edge']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ddos-rate-limit-scrubbing/audit")
async def api_audit_ddos_scrubbing(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ddos_scrubbing(body.get("edges"))
    return JSONResponse(res)


@router.post("/network/ddos-rate-limit-scrubbing/audit.md")
async def ui_audit_ddos_scrubbing_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ddos_scrubbing(body.get("edges"))
    return PlainTextResponse(render_ddos_scrubbing_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
