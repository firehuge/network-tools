"""Enterprise Physical Security (CCTV / Badge Access / PoE IoT) Network Isolation Auditor.

Evaluates IP camera, badge-reader, and smart-building PoE networks for dedicated
L3-firewalled VLANs, 802.1X/MACsec on exposed exterior/lobby jacks, blocked
outbound P2P cloud relays, TLS-encrypted RTSP/ONVIF streams, and SIEM tamper alerts.
Aligned with NIST SP 800-82, CISA IoT Network Segmentation, and NDAA Sec 889.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CCTV_IOT = [
    ("facility_zone", "Facility physical-security VLAN or PoE zone", "text"),
    ("system_stack", "Systems (Axis/Genetec VMS, LenelS2 Badge, Verkada, BACnet)", "text"),
    ("dedicated_l3_fw_vlan", "Cameras and badge controllers isolated on dedicated L3-firewalled VLAN", "bool"),
    ("exposed_poe_8021x_macsec", "Exterior/lobby PoE jacks enforce 802.1X/MACsec + sticky port-security", "bool"),
    ("outbound_p2p_cloud_blocked", "Default-deny outbound internet blocks unauthorized P2P/STUN camera relays", "bool"),
    ("rtsp_onvif_tls_encrypted", "RTSP/ONVIF video feeds and badge-controller links enforce TLS encryption", "bool"),
    ("port_tamper_alerts_siem", "Link-down/MAC-spoof tamper events on exterior PoE jacks alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified physical-security CCTV/Badge/IoT network findings", "text"),
]

_DEMO_CCTV = [
    {
        "facility_zone": "hq-physsec-cctv-badge-vlan420",
        "system_stack": "Axis NDAA-Compliant + Genetec VMS + LenelS2",
        "dedicated_l3_fw_vlan": True,
        "exposed_poe_8021x_macsec": True,
        "outbound_p2p_cloud_blocked": True,
        "rtsp_onvif_tls_encrypted": True,
        "port_tamper_alerts_siem": True,
    },
    {
        "facility_zone": "warehouse-flat-corp-poe-cams",
        "system_stack": "Unmanaged PoE Cameras on Corp Data VLAN",
        "dedicated_l3_fw_vlan": False,
        "exposed_poe_8021x_macsec": False,
        "outbound_p2p_cloud_blocked": False,
        "rtsp_onvif_tls_encrypted": False,
        "port_tamper_alerts_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_physical_security_cctv_vlan(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CCTV
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_l3_fw_vlan", False):
            risk += 30
            notes.append("Cameras/badge readers share corporate LAN without L3 firewall isolation")
        if not item.get("exposed_poe_8021x_macsec", False):
            risk += 25
            notes.append("Exposed exterior/lobby PoE jacks lack 802.1X/MACsec (rogue-plug risk)")
        if not item.get("outbound_p2p_cloud_blocked", False):
            risk += 20
            notes.append("IoT/CCTV VLAN permits outbound P2P cloud relays to unapproved internet")
        if not item.get("rtsp_onvif_tls_encrypted", False):
            risk += 15
            notes.append("Camera video feeds or badge-controller traffic transmitted in cleartext")
        if not item.get("port_tamper_alerts_siem", False):
            risk += 10
            notes.append("Exterior PoE jack unplug/MAC-violation events not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "facility_zone": str(item.get("facility_zone", "unknown")),
            "system_stack": str(item.get("system_stack", "unknown")),
            "dedicated_l3_fw_vlan": bool(item.get("dedicated_l3_fw_vlan", False)),
            "exposed_poe_8021x_macsec": bool(item.get("exposed_poe_8021x_macsec", False)),
            "outbound_p2p_cloud_blocked": bool(item.get("outbound_p2p_cloud_blocked", False)),
            "rtsp_onvif_tls_encrypted": bool(item.get("rtsp_onvif_tls_encrypted", False)),
            "port_tamper_alerts_siem": bool(item.get("port_tamper_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_smart_building_iot_poe_cctv_vlan_isolation_auditor",
        "standards": ["NIST SP 800-82", "CISA IoT Segmentation", "NDAA Sec 889"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Physical Security (CCTV / Badge Access / PoE IoT) Network Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Facility Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Stack | L3 VLAN | PoE 802.1X | Block P2P | TLS Feeds | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['facility_zone']} | {r['system_stack']} | "
            f"{'Yes' if r['dedicated_l3_fw_vlan'] else 'No'} | "
            f"{'Yes' if r['exposed_poe_8021x_macsec'] else 'No'} | "
            f"{'Yes' if r['outbound_p2p_cloud_blocked'] else 'No'} | "
            f"{'Yes' if r['rtsp_onvif_tls_encrypted'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/physical-security-cctv-badge-iot-vlan/audit")
async def api_audit_cctv_iot(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_physical_security_cctv_vlan(body.get("items"))


@router.post("/network/physical-security-cctv-badge-iot-vlan.md", response_class=PlainTextResponse)
async def md_audit_cctv_iot(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_physical_security_cctv_vlan(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
