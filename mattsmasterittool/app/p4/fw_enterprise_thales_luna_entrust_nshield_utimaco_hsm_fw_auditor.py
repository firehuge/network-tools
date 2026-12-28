"""Firewall Enterprise Auditor FWV216D: Thales Luna / Entrust nShield / Utimaco Network HSM KMIP-PKCS11 Enclave FW Auditor."""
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
    """Evaluate Thales Luna / Entrust nShield / Utimaco Network HSM KMIP-PKCS11 Enclave FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "thales-luna").strip()
    zone = str(payload.get("zone") or "secops-enclave").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("hsm_vlan_strictly_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV216D-01", "severity": "high", "title": "Network HSM appliance resides on a shared server VLAN without micro-segmentation", "remediation": "Isolate Thales/Entrust/Utimaco HSMs in a dedicated cryptographic enclave VLAN with default-deny ACLs."})
    if payload.get("ntls_kmip_client_allowlisted", True) is False:
        score -= 25
        findings.append({"id": "FWV216D-02", "severity": "high", "title": "HSM NTLS/KMIP (TCP/1792, 5696, 9004) accepts connections from broad CIDRs", "remediation": "Restrict HSM client ports strictly to explicit /32 host IPs of enrolled CA/KMS/database clients."})
    if payload.get("hsm_ssh_ped_oob_only", True) is False:
        score -= 20
        findings.append({"id": "FWV216D-03", "severity": "high", "title": "HSM SSH admin or Remote PED port is reachable outside OOB crypto-officer zone", "remediation": "Restrict HSM SSH and Remote PED ports strictly to OOB crypto-officer management workstations."})
    if payload.get("ha_sync_link_encrypted_isolated", True) is False:
        score -= 15
        findings.append({"id": "FWV216D-04", "severity": "medium", "title": "HSM HA partition-replication traffic traverses untrusted or unencrypted links", "remediation": "Pin HSM HA sync traffic to dedicated encrypted inter-enclave links."})
    if payload.get("ntp_syslog_authenticated", True) is False:
        score -= 10
        findings.append({"id": "FWV216D-05", "severity": "low", "title": "HSM NTP or audit-syslog egress is unauthenticated or unrestricted", "remediation": "Restrict HSM egress strictly to internal authenticated NTP/NTS and TLS syslog servers."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.network_hsm_kmip_enclave.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-thales-luna-entrust-nshield-utimaco-hsm/audit")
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


@router.get("/network/fw-thales-luna-entrust-nshield-utimaco-hsm/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Thales Luna / Entrust nShield / Utimaco Network HSM KMIP-PKCS11 Enclave FW Auditor (FWV216D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
