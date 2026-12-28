"""Locus Robotics / MiR Fleet / AutoStore WCS AGV-AMR Warehouse Robotics FW Auditor (FWV228B).

Audits firewall segmentation and OT transport controls for autonomous mobile
robots (AMR/AGV) and warehouse control systems (WCS): dedicated OT-robotics
VLAN/Private-5G isolation, mTLS fleet-controller command channel, WCS-to-ERP
DMZ allowlist, signed robot-firmware OTA lock, and robot-to-robot lateral block.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("platform", "Warehouse AMR/AGV robotics platform", "text"),
    ("ot_robotics_vlan_isolated", "Robots isolated on dedicated OT VLAN or Private 5G slice", "bool"),
    ("fleet_ctrl_mtls_enforced", "Fleet controller command channel uses mTLS", "bool"),
    ("wcs_erp_dmz_allowlisted", "WCS-to-ERP integration pinned via DMZ allowlist", "bool"),
    ("ota_firmware_signed_locked", "Robot OTA firmware egress locked to signed vendor repo", "bool"),
    ("robot_lateral_blocked", "Robot-to-robot east-west lateral traffic blocked", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_amr_robotics(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "locus_robotics").strip().lower()
    ot_vlan = bool(payload.get("ot_robotics_vlan_isolated", False))
    mtls = bool(payload.get("fleet_ctrl_mtls_enforced", False))
    wcs_acl = bool(payload.get("wcs_erp_dmz_allowlisted", False))
    ota_lock = bool(payload.get("ota_firmware_signed_locked", False))
    lat_block = bool(payload.get("robot_lateral_blocked", False))

    findings: list[str] = []
    if not ot_vlan:
        findings.append("amr_robots_not_isolated_from_corporate_wifi")
    if not mtls:
        findings.append("amr_fleet_controller_command_channel_unauthenticated")
    if not wcs_acl:
        findings.append("wcs_to_erp_bridge_lacks_dmz_allowlist")
    if not ota_lock:
        findings.append("amr_robot_ota_firmware_egress_unrestricted")
    if not lat_block:
        findings.append("amr_robot_to_robot_east_west_lateral_open")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "platform": platform,
        "ot_robotics_vlan_isolated": ot_vlan,
        "fleet_ctrl_mtls_enforced": mtls,
        "wcs_erp_dmz_allowlisted": wcs_acl,
        "ota_firmware_signed_locked": ota_lock,
        "robot_lateral_blocked": lat_block,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/locus-mir-autostore-amr-robotics/audit")
async def api_audit_amr_robotics(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_amr_robotics(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
