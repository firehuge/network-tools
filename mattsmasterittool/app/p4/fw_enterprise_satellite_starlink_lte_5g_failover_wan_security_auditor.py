"""Enterprise LEO Satellite (Starlink) & 5G/LTE Cellular WAN Failover Security Auditor.

Evaluates branch wireless backup uplinks for full IPsec/SD-WAN overlay encryption,
strict NGFW security-profile parity with primary fiber WAN, disabled modem Wi-Fi
and carrier management interfaces, automated failover drills with QoS caps, and
SIEM WAN-failover alerting.
Aligned with NIST SP 800-53 CP-8 / SC-7 and CISA Resilient Branch Connectivity.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_LEO5G_WAN = [
    ("branch_site", "Branch or remote site failover WAN identifier", "text"),
    ("backup_transport", "Transport (Starlink Business Bypass, Cradlepoint 5G, FortiExtender LTE)", "text"),
    ("ipsec_sdwan_overlay_forced", "All backup WAN traffic rides encrypted IPsec/SD-WAN overlay (no raw bypass)", "bool"),
    ("ngfw_profile_parity_primary", "Backup WAN zone enforces identical IPS/AV/URL/DLP policy as primary fiber", "bool"),
    ("modem_wifi_mgmt_disabled", "Satellite/5G modem runs in bridge/bypass mode; built-in Wi-Fi/web UI disabled", "bool"),
    ("qos_cap_and_failover_tested", "Backup link enforces metered QoS policy and passes monthly failover drill", "bool"),
    ("wan_failover_alerts_siem", "Primary-to-backup WAN transitions and CGNAT anomalies alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified LEO Satellite / 5G WAN failover security findings", "text"),
]

_DEMO_LEO5G = [
    {
        "branch_site": "site-west-starlink-5g-sdwan",
        "backup_transport": "Starlink Business Bypass + Cradlepoint 5G",
        "ipsec_sdwan_overlay_forced": True,
        "ngfw_profile_parity_primary": True,
        "modem_wifi_mgmt_disabled": True,
        "qos_cap_and_failover_tested": True,
        "wan_failover_alerts_siem": True,
    },
    {
        "branch_site": "site-field-raw-lte-router",
        "backup_transport": "Consumer LTE Router w/ Default Wi-Fi",
        "ipsec_sdwan_overlay_forced": False,
        "ngfw_profile_parity_primary": False,
        "modem_wifi_mgmt_disabled": False,
        "qos_cap_and_failover_tested": False,
        "wan_failover_alerts_siem": False,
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


def audit_leo_satellite_5g_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_LEO5G
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ipsec_sdwan_overlay_forced", False):
            risk += 25
            notes.append("Backup satellite/5G uplink leaks corporate traffic outside IPsec/SD-WAN")
        if not item.get("ngfw_profile_parity_primary", False):
            risk += 25
            notes.append("Failover WAN zone drops IPS/DLP/URL inspection profiles during primary outage")
        if not item.get("modem_wifi_mgmt_disabled", False):
            risk += 20
            notes.append("Satellite/5G modem leaves built-in Wi-Fi SSID or local web admin enabled")
        if not item.get("qos_cap_and_failover_tested", False):
            risk += 15
            notes.append("Metered cellular/LEO backup lacks QoS shaping or regular failover testing")
        if not item.get("wan_failover_alerts_siem", False):
            risk += 15
            notes.append("Branch failover to backup wireless WAN not alerted in SOC/NOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "branch_site": str(item.get("branch_site", "unknown")),
            "backup_transport": str(item.get("backup_transport", "unknown")),
            "ipsec_sdwan_overlay_forced": bool(item.get("ipsec_sdwan_overlay_forced", False)),
            "ngfw_profile_parity_primary": bool(item.get("ngfw_profile_parity_primary", False)),
            "modem_wifi_mgmt_disabled": bool(item.get("modem_wifi_mgmt_disabled", False)),
            "qos_cap_and_failover_tested": bool(item.get("qos_cap_and_failover_tested", False)),
            "wan_failover_alerts_siem": bool(item.get("wan_failover_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_satellite_starlink_lte_5g_failover_wan_security_auditor",
        "standards": ["NIST SP 800-53 CP-8 / SC-7", "CISA Resilient Branch Connectivity"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise LEO Satellite (Starlink) & 5G/LTE Cellular WAN Failover Security Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Branch Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Site | Transport | IPsec Overlay | NGFW Parity | Bridge Mode | QoS/Drill | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['branch_site']} | {r['backup_transport']} | "
            f"{'Yes' if r['ipsec_sdwan_overlay_forced'] else 'No'} | "
            f"{'Yes' if r['ngfw_profile_parity_primary'] else 'No'} | "
            f"{'Yes' if r['modem_wifi_mgmt_disabled'] else 'No'} | "
            f"{'Yes' if r['qos_cap_and_failover_tested'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/leo-satellite-5g-wan-failover-security/audit")
async def api_audit_leo5g_wan(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_leo_satellite_5g_failover(body.get("items"))


@router.post("/network/leo-satellite-5g-wan-failover-security.md", response_class=PlainTextResponse)
async def md_audit_leo5g_wan(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_leo_satellite_5g_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
