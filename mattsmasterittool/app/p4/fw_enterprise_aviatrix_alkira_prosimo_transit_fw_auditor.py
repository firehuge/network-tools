"""Firewall Enterprise Auditor FWV218B: Aviatrix / Alkira / Prosimo Multi-Cloud Transit & Cloud-WAN Gateway FW Auditor."""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS = [
    ("vendor", "Platform vendor", "text"),
    ("zone", "Security zone", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("finding_count", "Number of findings", "int"),
    ("findings", "Audit findings", "list"),
]


def audit_posture(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Aviatrix / Alkira / Prosimo Multi-Cloud Transit & Cloud-WAN Gateway FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "aviatrix-transit").strip()
    zone = str(payload.get("zone") or "infra-enclave").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("transit_firenet_inspection_enabled", True) is False:
        score -= 30
        findings.append({"id": "FWV218B-01", "severity": "high", "title": "East-west VPC/VNet transit traffic bypasses FireNet NGFW inspection", "remediation": "Enable Transit FireNet/service-insertion inspection for east-west and egress cloud flows."})
    if payload.get("network_domains_segmented", True) is False:
        score -= 25
        findings.append({"id": "FWV218B-02", "severity": "high", "title": "Prod, Dev, and Partner cloud network domains lack strict segmentation policy", "remediation": "Enforce explicit Multi-Cloud Network Segmentation (MCNS) connection policies between domains."})
    if payload.get("high_perf_ipsec_aes256_gcm", True) is False:
        score -= 20
        findings.append({"id": "FWV218B-03", "severity": "high", "title": "Inter-region cloud transit tunnels do not enforce IKEv2 AES-256-GCM", "remediation": "Enforce IKEv2 with AES-256-GCM across all inter-cloud and on-prem transit tunnels."})
    if payload.get("controller_mgmt_ip_restricted", True) is False:
        score -= 15
        findings.append({"id": "FWV218B-04", "severity": "medium", "title": "Multi-cloud transit controller UI/API is exposed to 0.0.0.0/0", "remediation": "Restrict transit controller HTTPS/443 and SSH management strictly to corporate OOB CIDRs."})
    if payload.get("egress_fqdn_filter_enforced", True) is False:
        score -= 10
        findings.append({"id": "FWV218B-05", "severity": "low", "title": "Cloud-WAN internet egress gateways lack FQDN allowlist filtering", "remediation": "Enable centralized FQDN egress filtering and block unapproved internet destinations."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.multicloud_transit_gateway.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-aviatrix-alkira-prosimo-transit/audit")
async def api_audit(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_posture(payload))


@router.get("/network/fw-aviatrix-alkira-prosimo-transit/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Aviatrix / Alkira / Prosimo Multi-Cloud Transit & Cloud-WAN Gateway FW Auditor (FWV218B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
