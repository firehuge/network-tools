"""Firewall Enterprise Auditor FWV219B: Dynatrace / Cisco AppDynamics / New Relic APM Gateway Egress FW Auditor."""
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
    """Evaluate Dynatrace / Cisco AppDynamics / New Relic APM Gateway Egress FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "dynatrace-activegate").strip()
    zone = str(payload.get("zone") or "enterprise-ops").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("activegate_proxy_centralized", True) is False:
        score -= 30
        findings.append({"id": "FWV219B-01", "severity": "high", "title": "Workload APM agents connect directly to internet SaaS instead of DMZ ActiveGate/controller proxy", "remediation": "Route OneAgent/AppDynamics/New Relic telemetry through a centralized DMZ gateway proxy."})
    if payload.get("egress_fqdn_pinned_tls13", True) is False:
        score -= 25
        findings.append({"id": "FWV219B-02", "severity": "high", "title": "APM SaaS egress rules permit broad internet HTTPS without tenant FQDN pinning", "remediation": "Restrict APM gateway outbound TCP/443 strictly to tenant-specific vendor FQDNs with TLS 1.2+/1.3."})
    if payload.get("synthetic_probe_zone_isolated", True) is False:
        score -= 20
        findings.append({"id": "FWV219B-03", "severity": "medium", "title": "Private synthetic-monitoring probes share unrestricted routing with production app tiers", "remediation": "Isolate private synthetic probe nodes in a dedicated monitoring VLAN with explicit target ACLs."})
    if payload.get("pii_data_masking_before_egress", True) is False:
        score -= 15
        findings.append({"id": "FWV219B-04", "severity": "medium", "title": "APM trace-capture payload scrubbing is not enforced prior to external SaaS egress", "remediation": "Enable URI/header/PII redaction on APM agents and gateways before telemetry leaves the perimeter."})
    if payload.get("apm_api_token_rotation_scoped", True) is False:
        score -= 10
        findings.append({"id": "FWV219B-05", "severity": "low", "title": "APM ingest/config API tokens lack least-privilege scoping", "remediation": "Separate ingest-only tokens from admin/config API tokens and restrict admin calls to OOB IPs."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.apm_activegate_telemetry_egress.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-dynatrace-appdynamics-newrelic-apm/audit")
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


@router.get("/network/fw-dynatrace-appdynamics-newrelic-apm/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Dynatrace / Cisco AppDynamics / New Relic APM Gateway Egress FW Auditor (FWV219B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
