"""Enterprise Infoblox BloxOne / Cisco Umbrella / Akamai ETP Protective-DNS Firewall Auditor (FWV225C).

Audits firewall enforcement around enterprise Protective DNS (PDNS) forwarders
(Infoblox BloxOne Threat Defense, Cisco Umbrella VA, Akamai Enterprise Threat Protector):
- Encrypted DoH/DoT upstream forwarding to PDNS resolvers
- Perimeter firewall drop of direct external UDP/TCP 53 and rogue DoH/DoT bypass
- Virtual-appliance AD identity-sync restricted to LDAPS TCP/636
- C2 sinkhole logging and forwarder management-plane isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("provider", "Protective-DNS provider (bloxone, cisco_umbrella, akamai_etp)", "text"),
    ("encrypted_upstream_enforced", "Whether forwarders use DoH/DoT to PDNS cloud", "bool"),
    ("direct_port53_blocked", "Whether perimeter FW blocks non-forwarder outbound port 53", "bool"),
    ("ad_sync_ldaps_only", "Whether VA identity-sync uses LDAPS 636 only", "bool"),
    ("sinkhole_egress_logged", "Whether PDNS sinkhole hits trigger SIEM alerts and block", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_pdns_forwarder(payload: dict[str, Any]) -> dict[str, Any]:
    provider = str(payload.get("provider") or "bloxone").strip().lower()
    encrypted_upstream_enforced = bool(payload.get("encrypted_upstream_enforced", False))
    direct_port53_blocked = bool(payload.get("direct_port53_blocked", False))
    ad_sync_ldaps_only = bool(payload.get("ad_sync_ldaps_only", False))
    sinkhole_egress_logged = bool(payload.get("sinkhole_egress_logged", False))
    va_mgmt_isolated = bool(payload.get("va_mgmt_isolated", False))

    findings: list[dict[str, Any]] = []
    if not encrypted_upstream_enforced:
        findings.append({
            "id": "FWV225C-001",
            "severity": "high",
            "title": "PDNS forwarder sends cleartext UDP/53 queries across WAN",
            "detail": f"Enable DoH/DoT or DNSCrypt between {provider} virtual appliances and PDNS cloud resolvers.",
        })
    if not direct_port53_blocked:
        findings.append({
            "id": "FWV225C-002",
            "severity": "critical",
            "title": "Workstations can bypass Protective DNS via direct outbound UDP/TCP 53",
            "detail": "Block outbound port 53 and known public DoH IPs for all hosts except authorized PDNS forwarders.",
        })
    if not ad_sync_ldaps_only:
        findings.append({
            "id": "FWV225C-003",
            "severity": "high",
            "title": "PDNS virtual appliance AD connector permits cleartext LDAP/389",
            "detail": "Restrict PDNS-to-DC firewall rules strictly to LDAPS TCP/636 with server cert verification.",
        })
    if not sinkhole_egress_logged:
        findings.append({
            "id": "FWV225C-004",
            "severity": "medium",
            "title": "PDNS C2 sinkhole traffic not logged/blocked on internal firewalls",
            "detail": "Log and alert on all connections to PDNS sinkhole IPs to catch compromised endpoints immediately.",
        })
    if not va_mgmt_isolated:
        findings.append({
            "id": "FWV225C-005",
            "severity": "medium",
            "title": "PDNS virtual-appliance admin console reachable from user VLANs",
            "detail": "Isolate PDNS VA SSH/API management strictly to network/security admin VLAN.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.bloxone_umbrella_akamai_etp_pdns.v1",
        "provider": provider,
        "encrypted_upstream_enforced": encrypted_upstream_enforced,
        "direct_port53_blocked": direct_port53_blocked,
        "ad_sync_ldaps_only": ad_sync_ldaps_only,
        "sinkhole_egress_logged": sinkhole_egress_logged,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/bloxone-umbrella-akamai-etp-pdns/audit")
async def api_audit_pdns_forwarder(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_pdns_forwarder(payload))


@router.get("/network/bloxone-umbrella-akamai-etp-pdns/report.md")
async def md_report_pdns_forwarder(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_pdns_forwarder({"provider": "bloxone", "encrypted_upstream_enforced": True, "direct_port53_blocked": True, "ad_sync_ldaps_only": True, "sinkhole_egress_logged": True, "va_mgmt_isolated": True})
    lines = [
        "# Protective-DNS Forwarder Firewall Audit Report",
        f"- Provider: `{res['provider']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
