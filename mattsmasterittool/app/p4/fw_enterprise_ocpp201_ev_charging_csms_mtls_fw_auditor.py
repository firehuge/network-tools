"""ChargePoint / ABB Terra / Kempower OCPP 2.0.1 EV Charging CSMS mTLS FW Auditor (FWV227B).

Audits firewall segmentation and transport controls for EV charging station
management systems (CSMS) speaking OCPP 2.0.1 over WebSockets: Security Profile
3 mutual TLS client certificates, WSS TLS 1.3 enforcement, dedicated EV-charger
VLAN isolation, signed firmware OTA allowlist, and east-west charger-to-charger
blocking.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("vendor", "EV charging CSMS vendor platform", "text"),
    ("ocpp_profile3_mtls", "OCPP 2.0.1 Security Profile 3 mTLS client certs enforced", "bool"),
    ("wss_tls13_only", "WebSocket transport locked to WSS TLS 1.3", "bool"),
    ("charger_vlan_isolated", "EV chargers isolated on dedicated non-corporate VLAN", "bool"),
    ("ota_firmware_allowlisted", "Signed OTA firmware egress restricted to vendor CDN", "bool"),
    ("east_west_blocked", "Charger-to-charger east-west traffic blocked", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_ocpp_csms(payload: dict[str, Any]) -> dict[str, Any]:
    vendor = str(payload.get("vendor") or "chargepoint").strip().lower()
    mtls = bool(payload.get("ocpp_profile3_mtls", False))
    wss13 = bool(payload.get("wss_tls13_only", False))
    vlan_iso = bool(payload.get("charger_vlan_isolated", False))
    ota_acl = bool(payload.get("ota_firmware_allowlisted", False))
    ew_block = bool(payload.get("east_west_blocked", False))

    findings: list[str] = []
    if not mtls:
        findings.append("ocpp201_security_profile3_mtls_not_enforced")
    if not wss13:
        findings.append("ocpp_websocket_cleartext_ws_or_legacy_tls_allowed")
    if not vlan_iso:
        findings.append("ev_charger_vlan_not_isolated_from_corp_lan")
    if not ota_acl:
        findings.append("charger_ota_firmware_egress_unrestricted")
    if not ew_block:
        findings.append("charger_to_charger_east_west_lateral_movement_open")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "vendor": vendor,
        "ocpp_profile3_mtls": mtls,
        "wss_tls13_only": wss13,
        "charger_vlan_isolated": vlan_iso,
        "ota_firmware_allowlisted": ota_acl,
        "east_west_blocked": ew_block,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/ocpp201-ev-charging-csms-mtls/audit")
async def api_audit_ocpp_csms(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_ocpp_csms(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
