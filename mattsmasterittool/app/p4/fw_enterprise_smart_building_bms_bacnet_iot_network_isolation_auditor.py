"""Enterprise Smart-Building BMS (BACnet/HVAC, IP Cameras & Badge Access) Isolation Auditor.

Evaluates building-management and physical-security networks (HVAC BACnet/IP,
PoE IP cameras, badge-reader panels) for strict firewall/VRF isolation from
corporate AD/servers, blocked direct internet egress, NAC PoE port-security
binding, rotated vendor credentials, and SIEM rogue-BMS alerting.
Aligned with NIST SP 800-82 Rev 3 (OT/BMS) and CISA Building Automation Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BMS_ISO = [
    ("bms_site_zone", "Enterprise building automation (BMS/HVAC) or physical-security VLAN", "text"),
    ("bms_systems", "Connected Systems (BACnet/IP HVAC, PoE CCTV, Lenel/HID Badge Access)", "text"),
    ("isolated_from_corp_ad_servers", "BMS & camera VLANs strictly isolated by firewall from corp AD & server subnets", "bool"),
    ("direct_internet_egress_blocked", "Direct internet egress denied (prevents camera/HVAC botnet & cloud exfil)", "bool"),
    ("poe_port_security_nac_bound", "Exterior PoE camera/badge jacks enforce NAC profiling & sticky MAC port-security", "bool"),
    ("zero_default_vendor_creds", "Default OEM passwords & unencrypted Telnet/HTTP disabled on controllers/NVRs", "bool"),
    ("bms_anomaly_alerts_siem", "Unauthorized BACnet writes, unplugged exterior PoE jacks & scans alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified smart-building BMS & physical-security network isolation findings", "text"),
]

_DEMO_BMS = [
    {
        "bms_site_zone": "hq-bms-hvac-cctv-isolated-vrf",
        "bms_systems": "BACnet/SC HVAC + Axis PoE CCTV + HID Badge Panels (Isolated VRF + NAC)",
        "isolated_from_corp_ad_servers": True,
        "direct_internet_egress_blocked": True,
        "poe_port_security_nac_bound": True,
        "zero_default_vendor_creds": True,
        "bms_anomaly_alerts_siem": True,
    },
    {
        "bms_site_zone": "warehouse-flat-lan-hvac-cameras",
        "bms_systems": "Flat Corp-VLAN HVAC & Exterior PoE Cameras (Internet Open / Default Admin)",
        "isolated_from_corp_ad_servers": False,
        "direct_internet_egress_blocked": False,
        "poe_port_security_nac_bound": False,
        "zero_default_vendor_creds": False,
        "bms_anomaly_alerts_siem": False,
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


def audit_bms_bacnet_physical_iso(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BMS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("isolated_from_corp_ad_servers", False):
            risk += 30
            notes.append("BMS/HVAC/camera VLAN can reach corporate AD/servers (classic HVAC pivot vector)")
        if not item.get("poe_port_security_nac_bound", False):
            risk += 25
            notes.append("Exterior PoE camera jacks lack NAC/port-security (physical drop-box risk)")
        if not item.get("direct_internet_egress_blocked", False):
            risk += 20
            notes.append("Unrestricted internet egress exposes embedded BMS/NVR devices to C2/botnets")
        if not item.get("zero_default_vendor_creds", False):
            risk += 15
            notes.append("Default OEM credentials or cleartext Telnet/HTTP active on BMS controllers")
        if not item.get("bms_anomaly_alerts_siem", False):
            risk += 10
            notes.append("Exterior PoE link-flap and unauthorized BMS traffic not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "bms_site_zone": str(item.get("bms_site_zone", "unknown")),
            "bms_systems": str(item.get("bms_systems", "unknown")),
            "isolated_from_corp_ad_servers": bool(item.get("isolated_from_corp_ad_servers", False)),
            "direct_internet_egress_blocked": bool(item.get("direct_internet_egress_blocked", False)),
            "poe_port_security_nac_bound": bool(item.get("poe_port_security_nac_bound", False)),
            "zero_default_vendor_creds": bool(item.get("zero_default_vendor_creds", False)),
            "bms_anomaly_alerts_siem": bool(item.get("bms_anomaly_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_smart_building_bms_bacnet_iot_network_isolation_auditor",
        "standards": ["NIST SP 800-82 Rev 3 (OT/BMS)", "CISA Building Automation Guidance"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Smart-Building BMS (BACnet/HVAC, Cameras & Badge) Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **BMS Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| BMS Zone | Systems | Corp Iso | No Inet | PoE NAC | No Def PW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['bms_site_zone']} | {r['bms_systems']} | "
            f"{'Yes' if r['isolated_from_corp_ad_servers'] else 'No'} | "
            f"{'Yes' if r['direct_internet_egress_blocked'] else 'No'} | "
            f"{'Yes' if r['poe_port_security_nac_bound'] else 'No'} | "
            f"{'Yes' if r['zero_default_vendor_creds'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bms-bacnet-physical-sec-iso/audit")
async def api_audit_bms_iso(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bms_bacnet_physical_iso(body.get("items"))


@router.post("/network/bms-bacnet-physical-sec-iso.md", response_class=PlainTextResponse)
async def md_audit_bms_iso(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bms_bacnet_physical_iso(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
