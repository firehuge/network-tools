"""Enterprise Cloudflare Magic Transit / Akamai Prolexic / Radware DefensePro DDoS-Tunnel FW Auditor (FWV226C).

Audits perimeter firewall posture for BGP/GRE/IPSec DDoS scrubbing-center tunnels
(Cloudflare Magic Transit, Akamai Prolexic Routed, Radware DefensePro):
- Outer GRE/IPSec endpoints strictly allowlisted to documented scrubbing-PoP CIDRs
- Direct-to-origin public IP bypass blocked on ISP/edge firewall
- BGP peering protected by TCP-AO/MD5, GTSM (TTL=255), and max-prefix caps
- MSS clamping / MTU hygiene and scrubbing-portal API admin isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("scrubber", "DDoS scrubbing provider (magic_transit, akamai_prolexic, radware_defensepro)", "text"),
    ("gre_outer_ip_allowlisted", "Whether GRE/IPSec tunnel outer IPs allow only scrubber PoPs", "bool"),
    ("origin_bypass_blocked", "Whether direct-to-origin traffic bypassing scrubber is dropped", "bool"),
    ("bgp_auth_and_max_prefix", "Whether BGP session enforces TCP-AO/MD5 and max-prefix limits", "bool"),
    ("mss_clamping_configured", "Whether TCP MSS clamping prevents GRE fragmentation drops", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_ddos_scrubber(payload: dict[str, Any]) -> dict[str, Any]:
    scrubber = str(payload.get("scrubber") or "magic_transit").strip().lower()
    gre_outer_ip_allowlisted = bool(payload.get("gre_outer_ip_allowlisted", False))
    origin_bypass_blocked = bool(payload.get("origin_bypass_blocked", False))
    bgp_auth_and_max_prefix = bool(payload.get("bgp_auth_and_max_prefix", False))
    mss_clamping_configured = bool(payload.get("mss_clamping_configured", False))
    scrubber_api_isolated = bool(payload.get("scrubber_api_isolated", False))

    findings: list[dict[str, Any]] = []
    if not gre_outer_ip_allowlisted:
        findings.append({
            "id": "FWV226C-001",
            "severity": "critical",
            "title": "GRE/IPSec DDoS return-tunnel outer IP accepts arbitrary internet sources",
            "detail": f"Restrict IP protocol 47 (GRE) / UDP 500,4500 strictly to documented {scrubber} PoP anycast IPs.",
        })
    if not origin_bypass_blocked:
        findings.append({
            "id": "FWV226C-002",
            "severity": "critical",
            "title": "Edge firewall allows direct-to-origin traffic bypassing DDoS scrubber",
            "detail": "Drop non-scrubber ingress to protected VIPs on ISP-facing edge ACLs to defeat origin-IP leaks.",
        })
    if not bgp_auth_and_max_prefix:
        findings.append({
            "id": "FWV226C-003",
            "severity": "high",
            "title": "Scrubber BGP session lacks TCP-AO/MD5 or max-prefix guard",
            "detail": "Enforce TCP-AO/MD5, GTSM, and strict prefix-list/max-prefix caps on scrubbing BGP sessions.",
        })
    if not mss_clamping_configured:
        findings.append({
            "id": "FWV226C-004",
            "severity": "medium",
            "title": "TCP MSS clamping missing on GRE/IPSec scrubbing tunnel",
            "detail": "Clamp TCP MSS (<=1416/1360) on scrubbing tunnel interfaces to prevent PMTUD blackholing.",
        })
    if not scrubber_api_isolated:
        findings.append({
            "id": "FWV226C-005",
            "severity": "medium",
            "title": "DDoS mitigation API/BGP-withdraw automation unisolated",
            "detail": "Restrict scrubber API tokens and BGP-diversion triggers strictly to NOC/SecOps bastion.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.magic_transit_prolexic_defensepro_ddos.v1",
        "scrubber": scrubber,
        "gre_outer_ip_allowlisted": gre_outer_ip_allowlisted,
        "origin_bypass_blocked": origin_bypass_blocked,
        "bgp_auth_and_max_prefix": bgp_auth_and_max_prefix,
        "mss_clamping_configured": mss_clamping_configured,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/magic-transit-prolexic-defensepro-ddos/audit")
async def api_audit_ddos_scrubber(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_ddos_scrubber(payload))


@router.get("/network/magic-transit-prolexic-defensepro-ddos/report.md")
async def md_report_ddos_scrubber(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_ddos_scrubber({"scrubber": "magic_transit", "gre_outer_ip_allowlisted": True, "origin_bypass_blocked": True, "bgp_auth_and_max_prefix": True, "mss_clamping_configured": True, "scrubber_api_isolated": True})
    lines = [
        "# DDoS Scrubbing-Tunnel Firewall Audit Report",
        f"- Scrubber: `{res['scrubber']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
