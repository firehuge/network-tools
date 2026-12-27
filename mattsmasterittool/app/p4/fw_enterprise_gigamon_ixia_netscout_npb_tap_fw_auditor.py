"""Firewall Enterprise Auditor FWV214D: Gigamon / Keysight Ixia / NetScout Network Packet Broker (NPB) TAP-Fabric FW Auditor."""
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
    """Evaluate Gigamon / Keysight Ixia / NetScout Network Packet Broker (NPB) TAP-Fabric FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "gigamon-hc").strip()
    zone = str(payload.get("zone") or "security-plane").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("oob_mgmt_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV214D-01", "severity": "high", "title": "NPB management plane is reachable from production or untrusted zones", "remediation": "Isolate Gigamon/Ixia/NetScout management interfaces on a dedicated OOB management VRF/VLAN."})
    if payload.get("tool_ports_unidirectional", True) is False:
        score -= 25
        findings.append({"id": "FWV214D-02", "severity": "high", "title": "Passive TAP/SPAN tool ports permit bidirectional TX injection into production", "remediation": "Configure passive monitoring tool ports as unidirectional RX-only or use optical TAPs to prevent packet injection."})
    if payload.get("tls_decrypt_keystore_hardened", True) is False:
        score -= 20
        findings.append({"id": "FWV214D-03", "severity": "high", "title": "Inline TLS-decryption key store lacks HSM/RBAC isolation on NPB", "remediation": "Restrict TLS decryption private keys to dedicated crypto-admin RBAC roles and HSM-backed storage."})
    if payload.get("snmpv3_authpriv_only", True) is False:
        score -= 15
        findings.append({"id": "FWV214D-04", "severity": "medium", "title": "NPB exposes legacy SNMPv1/v2c polling", "remediation": "Disable SNMPv1/v2c and require SNMPv3 authPriv restricted to NMS collector IPs."})
    if payload.get("inline_bypass_fail_policy_verified", True) is False:
        score -= 10
        findings.append({"id": "FWV214D-05", "severity": "low", "title": "Inline security-tool bypass heartbeat and fail-policy unverified", "remediation": "Document and test heartbeat fail-open/fail-closed behavior per compliance tier."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.npb_tap_span_fabric.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-gigamon-ixia-netscout-npb-tap/audit")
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


@router.get("/network/fw-gigamon-ixia-netscout-npb-tap/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Gigamon / Keysight Ixia / NetScout Network Packet Broker (NPB) TAP-Fabric FW Auditor (FWV214D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
