"""Firewall Enterprise Auditor FWV219C: Progress Kemp LoadMaster / A10 Thunder / Radware Alteon ADC FW Auditor."""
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
    """Evaluate Progress Kemp LoadMaster / A10 Thunder / Radware Alteon ADC FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "a10-thunder").strip()
    zone = str(payload.get("zone") or "enterprise-ops").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("adc_mgmt_gui_ssh_oob_only", True) is False:
        score -= 30
        findings.append({"id": "FWV219C-01", "severity": "high", "title": "ADC management GUI/SSH/aXAPI is exposed on VIP data interfaces", "remediation": "Bind Kemp/A10/Radware management services strictly to OOB management interfaces."})
    if payload.get("backend_reencrypt_tls12_plus", True) is False:
        score -= 25
        findings.append({"id": "FWV219C-02", "severity": "high", "title": "ADC terminates TLS at edge and forwards plaintext HTTP to backend app pools", "remediation": "Enable end-to-end TLS 1.2+/1.3 re-encryption between ADC and backend server pools."})
    if payload.get("ha_vrrp_sync_authenticated", True) is False:
        score -= 20
        findings.append({"id": "FWV219C-03", "severity": "high", "title": "ADC HA state-sync and VRRP heartbeats run unauthenticated over shared VLANs", "remediation": "Isolate ADC HA sync links and enable VRRP/session-sync authentication and encryption."})
    if payload.get("legacy_tls_and_rc4_disabled", True) is False:
        score -= 15
        findings.append({"id": "FWV219C-04", "severity": "medium", "title": "ADC SSL-offload profiles permit TLS 1.0/1.1 or weak ciphers", "remediation": "Enforce TLS 1.2+/1.3 with AEAD/ECDHE ciphers and HSTS on all external VIPs."})
    if payload.get("waf_ddos_syn_cookie_enabled", True) is False:
        score -= 10
        findings.append({"id": "FWV219C-05", "severity": "low", "title": "ADC SYN-flood cookie protection and L7 rate-limiting are disabled on external VIPs", "remediation": "Enable SYN-cookie protection and L7 connection rate-limiting on internet-facing VIPs."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.adc_kemp_a10_radware_offload.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-kemp-loadmaster-a10-radware-adc/audit")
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


@router.get("/network/fw-kemp-loadmaster-a10-radware-adc/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Progress Kemp LoadMaster / A10 Thunder / Radware Alteon ADC FW Auditor (FWV219C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
