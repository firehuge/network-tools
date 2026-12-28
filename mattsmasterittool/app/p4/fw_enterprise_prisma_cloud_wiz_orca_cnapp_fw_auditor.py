"""Firewall Enterprise Auditor FWV220D: Palo Alto Prisma Cloud / Wiz / Orca Security CNAPP Scanner & Defender FW Auditor."""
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
    """Evaluate Palo Alto Prisma Cloud / Wiz / Orca Security CNAPP Scanner & Defender FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "prisma-cloud").strip()
    zone = str(payload.get("zone") or "branch-cloud-edge").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("defender_console_mtls_scoped", True) is False:
        score -= 30
        findings.append({"id": "FWV220D-01", "severity": "high", "title": "Runtime CNAPP Defender-to-Console channel lacks mTLS or allows broad ingress", "remediation": "Restrict CNAPP console WebSocket/HTTPS ports strictly to Defender subnets with mTLS."})
    if payload.get("outpost_scanner_vpc_isolated", True) is False:
        score -= 25
        findings.append({"id": "FWV220D-02", "severity": "high", "title": "Agentless snapshot-scanner Outpost VPC permits unrestricted lateral routing", "remediation": "Isolate CNAPP Outpost scanner subnets with deny-all east-west security groups."})
    if payload.get("saas_egress_fqdn_pinned", True) is False:
        score -= 20
        findings.append({"id": "FWV220D-03", "severity": "high", "title": "CNAPP SaaS telemetry egress permits broad internet HTTPS without FQDN pinning", "remediation": "Pin outbound CNAPP egress strictly to regional vendor API FQDNs over TLS 1.3."})
    if payload.get("admission_webhook_fail_policy_set", True) is False:
        score -= 15
        findings.append({"id": "FWV220D-04", "severity": "medium", "title": "Kubernetes CNAPP admission-controller webhook lacks TLS cert rotation or namespace exclusions", "remediation": "Enforce TLS-verified admission webhooks with explicit system-namespace guardrails."})
    if payload.get("cross_account_iam_external_id", True) is False:
        score -= 10
        findings.append({"id": "FWV220D-05", "severity": "low", "title": "CNAPP cloud-connector role lacks strict ExternalId and read-only scoping", "remediation": "Require ExternalId condition and least-privilege read-only IAM roles for CNAPP connectors."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cnapp_prisma_wiz_orca_egress.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-prisma-cloud-wiz-orca-cnapp/audit")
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


@router.get("/network/fw-prisma-cloud-wiz-orca-cnapp/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Palo Alto Prisma Cloud / Wiz / Orca Security CNAPP Scanner & Defender FW Auditor (FWV220D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
