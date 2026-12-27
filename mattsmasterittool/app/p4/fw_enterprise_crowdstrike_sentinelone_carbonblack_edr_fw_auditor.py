"""Firewall Enterprise Auditor FWV214B: CrowdStrike Falcon / SentinelOne / Carbon Black EDR-XDR Agent Egress FW Auditor."""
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
    """Evaluate CrowdStrike Falcon / SentinelOne / Carbon Black EDR-XDR Agent Egress FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "crowdstrike-falcon").strip()
    zone = str(payload.get("zone") or "security-plane").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("tls_pinned_bypass_scoped", True) is False:
        score -= 25
        findings.append({"id": "FWV214B-01", "severity": "high", "title": "SSL-inspection bypass for EDR agents is not strictly scoped to vendor FQDNs", "remediation": "Restrict TLS-decryption bypass rules to published CrowdStrike/SentinelOne/Carbon Black cloud FQDNs only."})
    if payload.get("egress_port_443_only", True) is False:
        score -= 20
        findings.append({"id": "FWV214B-02", "severity": "high", "title": "EDR agent egress allows non-443 or broad outbound ports", "remediation": "Limit EDR sensor egress to TCP/443 HTTPS toward regional cloud telemetry endpoints."})
    if payload.get("no_untrusted_inbound_mgmt", True) is False:
        score -= 25
        findings.append({"id": "FWV214B-03", "severity": "high", "title": "EDR management relay or console reachable from untrusted zones", "remediation": "Block inbound access to local EDR proxy/relay ports from untrusted and internet zones."})
    if payload.get("proxy_mtls_or_auth_enforced", True) is False:
        score -= 15
        findings.append({"id": "FWV214B-04", "severity": "medium", "title": "EDR egress proxy lacks authenticated or mTLS channel enforcement", "remediation": "Enforce explicit proxy authentication or mTLS for air-gapped/proxied EDR sensor egress."})
    if payload.get("soar_webhook_egress_restricted", True) is False:
        score -= 15
        findings.append({"id": "FWV214B-05", "severity": "medium", "title": "EDR-to-SIEM/SOAR webhook egress is unrestricted", "remediation": "Restrict EDR webhook and event-stream destinations to authorized SIEM/SOAR collector IPs."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.edr_xdr_agent_egress.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-crowdstrike-sentinelone-carbonblack-edr/audit")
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


@router.get("/network/fw-crowdstrike-sentinelone-carbonblack-edr/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# CrowdStrike Falcon / SentinelOne / Carbon Black EDR-XDR Agent Egress FW Auditor (FWV214B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
