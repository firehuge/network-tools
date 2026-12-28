"""Firewall Enterprise Auditor FWV216C: SailPoint IdentityIQ / Saviynt / CyberArk IGA Connector-Vault FW Auditor."""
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
    """Evaluate SailPoint IdentityIQ / Saviynt / CyberArk IGA Connector-Vault FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "sailpoint-iiq").strip()
    zone = str(payload.get("zone") or "secops-enclave").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("va_outbound_443_only", True) is False:
        score -= 25
        findings.append({"id": "FWV216C-01", "severity": "high", "title": "IGA Virtual Appliance (VA) permits inbound internet connections or non-443 cloud egress", "remediation": "Restrict IGA Virtual Appliances to outbound TCP/443 TLS 1.3 only toward tenant cloud endpoints."})
    if payload.get("ad_ldaps_636_enforced", True) is False:
        score -= 25
        findings.append({"id": "FWV216C-02", "severity": "high", "title": "IGA-to-Active Directory connector uses plaintext LDAP/389 instead of LDAPS/636", "remediation": "Block TCP/389 from IGA VA subnets and enforce LDAPS/636 or Kerberos-sealed WinRM HTTPS/5986."})
    if payload.get("jdbc_connector_tls_scoped", True) is False:
        score -= 20
        findings.append({"id": "FWV216C-03", "severity": "high", "title": "IGA database connectors allow unencrypted JDBC or broad DB-subnet access", "remediation": "Restrict IGA VA-to-DB rules to specific host IPs and TLS-encrypted database ports."})
    if payload.get("iga_admin_sso_oob_only", True) is False:
        score -= 15
        findings.append({"id": "FWV216C-04", "severity": "medium", "title": "IGA administration UI exposed to general corporate or untrusted subnets", "remediation": "Restrict IGA admin consoles to privileged identity-admin jump hosts with MFA."})
    if payload.get("audit_log_siem_tls", True) is False:
        score -= 15
        findings.append({"id": "FWV216C-05", "severity": "medium", "title": "IGA provisioning audit events are not forwarded over encrypted SIEM channels", "remediation": "Forward IGA lifecycle audit logs to SIEM over TLS syslog (TCP/6514) or HTTPS API."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.iga_connector_vault.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-sailpoint-saviynt-cyberark-iga/audit")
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


@router.get("/network/fw-sailpoint-saviynt-cyberark-iga/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# SailPoint IdentityIQ / Saviynt / CyberArk IGA Connector-Vault FW Auditor (FWV216C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
