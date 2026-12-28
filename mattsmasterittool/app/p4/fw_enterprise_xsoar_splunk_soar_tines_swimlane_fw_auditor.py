"""Firewall Enterprise Auditor FWV216B: Palo Alto XSOAR / Splunk SOAR / Tines / Swimlane Automation Engine FW Auditor."""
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
    """Evaluate Palo Alto XSOAR / Splunk SOAR / Tines / Swimlane Automation Engine FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "palo-alto-xsoar").strip()
    zone = str(payload.get("zone") or "secops-enclave").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("engine_to_fw_api_scoped", True) is False:
        score -= 30
        findings.append({"id": "FWV216B-01", "severity": "high", "title": "SOAR engine-to-firewall management API access is not restricted to dedicated OOB engine IPs", "remediation": "Permit firewall management API calls strictly from designated SOAR automation engine IPs."})
    if payload.get("playbook_egress_allowlisted", True) is False:
        score -= 25
        findings.append({"id": "FWV216B-02", "severity": "high", "title": "SOAR playbook outbound HTTP/webhook egress has unrestricted internet access (SSRF risk)", "remediation": "Enforce explicit FQDN/IP egress allowlisting on SOAR engine subnets to prevent playbook SSRF."})
    if payload.get("webhook_ingress_hmac_mtls", True) is False:
        score -= 20
        findings.append({"id": "FWV216B-03", "severity": "high", "title": "Inbound SOAR trigger webhooks lack mTLS or HMAC signature verification", "remediation": "Require mTLS or HMAC-signed payloads on all inbound SOAR webhook listeners."})
    if payload.get("secrets_vault_mtls_only", True) is False:
        score -= 15
        findings.append({"id": "FWV216B-04", "severity": "medium", "title": "SOAR integration credential retrieval from PAM/vault lacks mTLS", "remediation": "Route SOAR-to-vault credential fetches over mTLS in the isolated management VRF."})
    if payload.get("dev_prod_soar_segmented", True) is False:
        score -= 10
        findings.append({"id": "FWV216B-05", "severity": "low", "title": "Dev/staging SOAR engines can reach production firewall management planes", "remediation": "Block dev/staging SOAR subnets from reaching production network device management IPs."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.soar_playbook_automation_egress.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-xsoar-splunk-soar-tines-swimlane/audit")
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


@router.get("/network/fw-xsoar-splunk-soar-tines-swimlane/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Palo Alto XSOAR / Splunk SOAR / Tines / Swimlane Automation Engine FW Auditor (FWV216B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
