"""Firewall Enterprise Auditor FWV214C: Proofpoint / Mimecast / Barracuda Secure Email Gateway (SEG) SMTP-TLS FW Auditor."""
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
    """Evaluate Proofpoint / Mimecast / Barracuda Secure Email Gateway (SEG) SMTP-TLS FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "proofpoint-seg").strip()
    zone = str(payload.get("zone") or "security-plane").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("direct_smtp_bypass_blocked", True) is False:
        score -= 30
        findings.append({"id": "FWV214C-01", "severity": "high", "title": "Internal mail servers accept direct internet SMTP port 25 bypassing SEG", "remediation": "Restrict inbound TCP/25 to mail servers strictly to authorized Proofpoint/Mimecast/Barracuda relay CIDRs."})
    if payload.get("starttls_and_mta_sts_enforced", True) is False:
        score -= 20
        findings.append({"id": "FWV214C-02", "severity": "high", "title": "SEG SMTP relay lacks enforced TLS 1.2+/1.3 or MTA-STS policy", "remediation": "Enable mandatory STARTTLS (TLS 1.2/1.3) and publish MTA-STS + TLS-RPT policies."})
    if payload.get("dmarc_reject_enforced", True) is False:
        score -= 20
        findings.append({"id": "FWV214C-03", "severity": "high", "title": "SEG ingress does not enforce DMARC p=reject with SPF/DKIM alignment", "remediation": "Enforce DMARC p=reject on SEG ingress and quarantine unaligned spoofing attempts."})
    if payload.get("outbound_smarthost_locked", True) is False:
        score -= 15
        findings.append({"id": "FWV214C-04", "severity": "medium", "title": "Internal subnets can send outbound TCP/25 directly without SEG smarthost", "remediation": "Block outbound TCP/25 from all internal VLANs except authorized SEG smarthost relays."})
    if payload.get("seg_admin_ui_isolated", True) is False:
        score -= 15
        findings.append({"id": "FWV214C-05", "severity": "medium", "title": "SEG administration console is exposed outside management zone", "remediation": "Isolate SEG admin UI and API endpoints to OOB management zone with SSO/MFA."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.seg_smtp_tls_relay.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-proofpoint-mimecast-barracuda-seg/audit")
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


@router.get("/network/fw-proofpoint-mimecast-barracuda-seg/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Proofpoint / Mimecast / Barracuda Secure Email Gateway (SEG) SMTP-TLS FW Auditor (FWV214C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
