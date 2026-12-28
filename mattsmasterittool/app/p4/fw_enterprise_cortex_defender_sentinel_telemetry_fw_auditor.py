"""Firewall Enterprise Auditor FWV221C: Palo Alto Cortex XDR / Microsoft Defender / Sentinel AMA Telemetry FW Auditor."""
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
    """Evaluate Palo Alto Cortex XDR / Microsoft Defender / Sentinel AMA Telemetry FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "palo-alto-cortex").strip()
    zone = str(payload.get("zone") or "dmz-ingress").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("broker_vm_ama_proxy_centralized", True) is False:
        score -= 30
        findings.append({"id": "FWV221C-01", "severity": "high", "title": "Endpoints send telemetry directly to public cloud instead of hardened Broker VM / AMA forwarder", "remediation": "Aggregate Cortex XDR/Defender/Sentinel AMA traffic through a dedicated DMZ Broker VM or proxy."})
    if payload.get("tls_inspect_bypass_fqdn_pinned", True) is False:
        score -= 25
        findings.append({"id": "FWV221C-02", "severity": "high", "title": "TLS-inspection bypass for security telemetry is wildcarded instead of pinned to vendor FQDNs", "remediation": "Scope SSL-decryption bypass strictly to official regional Cortex/Defender/Azure Monitor FQDNs."})
    if payload.get("dcr_ingest_private_link_or_tls13", True) is False:
        score -= 20
        findings.append({"id": "FWV221C-03", "severity": "high", "title": "Log-collection Data Collection Rules (DCR) traverse unencrypted or unauthenticated relays", "remediation": "Enforce TLS 1.2+/1.3 or Private Link for all AMA/Defender/Cortex ingest pipelines."})
    if payload.get("live_response_remote_shell_audited", True) is False:
        score -= 15
        findings.append({"id": "FWV221C-04", "severity": "medium", "title": "EDR Live Response / remote-shell egress channel lacks RBAC and SIEM audit correlation", "remediation": "Restrict Live Response to Tier-2/3 IR roles and stream all session transcripts to SIEM."})
    if payload.get("broker_mgmt_oob_restricted", True) is False:
        score -= 10
        findings.append({"id": "FWV221C-05", "severity": "low", "title": "Broker VM / AMA collector SSH and web console reachable from general server VLANs", "remediation": "Restrict Broker VM and AMA collector management strictly to OOB SecOps jump hosts."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cortex_defender_sentinel_telemetry.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cortex-defender-sentinel-telemetry/audit")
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


@router.get("/network/fw-cortex-defender-sentinel-telemetry/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Palo Alto Cortex XDR / Microsoft Defender / Sentinel AMA Telemetry FW Auditor (FWV221C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
