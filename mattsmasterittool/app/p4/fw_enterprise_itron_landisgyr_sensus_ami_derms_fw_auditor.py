"""Itron OpenWay / Landis+Gyr Gridstream / Sensus FlexNet AMI Head-End & DERMS FW Auditor (FWV228D).

Audits utility firewall segmentation for Advanced Metering Infrastructure (AMI)
head-end systems and Distributed Energy Resource Management Systems (DERMS):
IEEE 2030.5 / DLMS-COSEM TLS 1.3 mTLS collector tunnels, ESP DMZ separation
between field-area collectors and head-end, MDM-to-billing unidirectional proxy
ACL, signed meter-firmware broadcast lock, and zero corporate-LAN reachability
to field collectors.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("ami_platform", "Utility AMI head-end or DERMS platform", "text"),
    ("collector_tls13_mtls", "Field-area collector backhaul uses TLS 1.3 mTLS", "bool"),
    ("esp_dmz_enforced", "Electronic Security Perimeter DMZ separates field and head-end", "bool"),
    ("mdm_billing_proxy_acl", "MDM-to-billing handoff pinned via unidirectional proxy ACL", "bool"),
    ("meter_ota_signed_locked", "Meter firmware broadcast restricted to signed PKI server", "bool"),
    ("corp_to_collector_denied", "Corporate LAN to field-area collector reachability denied", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_ami_derms(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("ami_platform") or "itron_openway").strip().lower()
    mtls = bool(payload.get("collector_tls13_mtls", False))
    esp_dmz = bool(payload.get("esp_dmz_enforced", False))
    mdm_acl = bool(payload.get("mdm_billing_proxy_acl", False))
    ota_lock = bool(payload.get("meter_ota_signed_locked", False))
    no_corp = bool(payload.get("corp_to_collector_denied", False))

    findings: list[str] = []
    if not mtls:
        findings.append("ami_field_collector_backhaul_not_tls13_mtls")
    if not esp_dmz:
        findings.append("ami_head_end_lacks_esp_dmz_boundary")
    if not mdm_acl:
        findings.append("mdm_to_billing_handoff_not_pinned_via_proxy")
    if not ota_lock:
        findings.append("smart_meter_ota_firmware_broadcast_unrestricted")
    if not no_corp:
        findings.append("corporate_lan_can_reach_ami_field_collectors")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "ami_platform": platform,
        "collector_tls13_mtls": mtls,
        "esp_dmz_enforced": esp_dmz,
        "mdm_billing_proxy_acl": mdm_acl,
        "meter_ota_signed_locked": ota_lock,
        "corp_to_collector_denied": no_corp,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/itron-landisgyr-sensus-ami-derms/audit")
async def api_audit_ami_derms(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_ami_derms(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
