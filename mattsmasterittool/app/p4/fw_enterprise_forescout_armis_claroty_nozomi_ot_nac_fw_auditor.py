"""Firewall Enterprise Auditor FWV215C: Forescout / Armis / Claroty / Nozomi OT-IoT NAC & Passive-Sensor FW Auditor."""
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
    """Evaluate Forescout / Armis / Claroty / Nozomi OT-IoT NAC & Passive-Sensor FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "claroty-ctd").strip()
    zone = str(payload.get("zone") or "endpoint-security").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("passive_span_interface_no_ip", True) is False:
        score -= 30
        findings.append({"id": "FWV215C-01", "severity": "high", "title": "OT passive monitoring sensor interface has an IP address or TX enabled into Purdue Level 1/2", "remediation": "Configure OT sensor capture interfaces as passive unnumbered RX-only SPAN/TAP ports."})
    if payload.get("collector_to_cmc_tls_pinned", True) is False:
        score -= 20
        findings.append({"id": "FWV215C-02", "severity": "high", "title": "Sensor-to-Central Management Console (CMC) telemetry lacks mutual TLS", "remediation": "Enforce mTLS on sensor-to-CMC uplinks across the IT/OT DMZ (Purdue Level 3.5)."})
    if payload.get("active_query_disabled_in_l1", True) is False:
        score -= 20
        findings.append({"id": "FWV215C-03", "severity": "high", "title": "Active SNMP/WMI/Modbus polling is enabled against fragile Purdue Level 0/1 PLCs", "remediation": "Disable active probing toward Level 0/1 controllers and rely on passive DPI."})
    if payload.get("nac_coa_radius_restricted", True) is False:
        score -= 15
        findings.append({"id": "FWV215C-04", "severity": "medium", "title": "NAC RADIUS CoA / switch-quarantine API is reachable from non-NAC subnets", "remediation": "Restrict RADIUS CoA (UDP/3799) and switch API ACLs strictly to authorized NAC appliance IPs."})
    if payload.get("ot_cloud_sync_proxy_gated", True) is False:
        score -= 15
        findings.append({"id": "FWV215C-05", "severity": "medium", "title": "OT threat-intel cloud feed bypasses Level 3.5 DMZ proxy", "remediation": "Route all signature/threat-intel updates through a dedicated Level 3.5 DMZ proxy."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.ot_iot_nac_passive_sensor.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-forescout-armis-claroty-nozomi-ot-nac/audit")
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


@router.get("/network/fw-forescout-armis-claroty-nozomi-ot-nac/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Forescout / Armis / Claroty / Nozomi OT-IoT NAC & Passive-Sensor FW Auditor (FWV215C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
