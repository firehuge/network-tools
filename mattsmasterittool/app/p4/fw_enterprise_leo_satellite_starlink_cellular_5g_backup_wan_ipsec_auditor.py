"""Enterprise LEO Satellite (Starlink) & 5G/LTE Backup WAN Overlay IPsec Auditor.

Evaluates branch & mobile backup WAN circuits (Starlink Business, Cradlepoint /
Sierra 5G/LTE) for mandatory encrypted IPsec/SD-WAN overlay (zero unencrypted
local breakout), CGNAT NAT-T keepalive & failover validation, disabled local
modem Wi-Fi/hotspots, metered-data caps, and SIEM failover/tamper alerting.
Aligned with NIST SP 800-53 SC-8 / CP-8 & Enterprise Resilient WAN Standards.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_LEO_5G_WAN = [
    ("backup_wan_site", "Enterprise branch or mobile site using LEO Satellite / 5G backup WAN", "text"),
    ("backup_wan_stack", "Backup WAN Stack (Starlink Business + Cradlepoint 5G + SD-WAN IPsec Overlay)", "text"),
    ("mandatory_ipsec_overlay_no_breakout", "100% of backup WAN traffic tunnels via encrypted IPsec/SD-WAN (zero uninspected breakout)", "bool"),
    ("cgnat_natt_failover_tested", "CGNAT/NAT-T keepalives and automated primary-to-backup WAN failover verified quarterly", "bool"),
    ("modem_local_wifi_hotspot_disabled", "Local Wi-Fi/hotspot and default admin portals disabled on all Starlink/5G modems", "bool"),
    ("metered_qos_billshock_guard", "Non-critical bulk/streaming traffic throttled on backup WAN to prevent bandwidth saturation", "bool"),
    ("failover_modem_tamper_siem", "WAN failover switches, SIM swaps and modem offline/tamper events alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified LEO Satellite & 5G backup WAN IPsec & bypass findings", "text"),
]

_DEMO_LEO = [
    {
        "backup_wan_site": "branch-hq-starlink-cradlepoint-5g-ipsec",
        "backup_wan_stack": "Starlink Business Bypass Mode + Cradlepoint 5G (IPsec SD-WAN Overlay + No Wi-Fi)",
        "mandatory_ipsec_overlay_no_breakout": True,
        "cgnat_natt_failover_tested": True,
        "modem_local_wifi_hotspot_disabled": True,
        "metered_qos_billshock_guard": True,
        "failover_modem_tamper_siem": True,
    },
    {
        "backup_wan_site": "remote-site-unmanaged-lte-open-wifi",
        "backup_wan_stack": "Unmanaged LTE/Starlink Router (Direct Cleartext Breakout / Open Modem Wi-Fi)",
        "mandatory_ipsec_overlay_no_breakout": False,
        "cgnat_natt_failover_tested": False,
        "modem_local_wifi_hotspot_disabled": False,
        "metered_qos_billshock_guard": False,
        "failover_modem_tamper_siem": False,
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


def audit_leo_satcom_5g_backup_wan(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_LEO
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mandatory_ipsec_overlay_no_breakout", False):
            risk += 30
            notes.append("Unencrypted direct breakout on Starlink/5G backup WAN bypasses central SWG/firewall inspection")
        if not item.get("modem_local_wifi_hotspot_disabled", False):
            risk += 25
            notes.append("Active Wi-Fi/hotspot on cellular/satellite modem creates shadow-network bypass around 802.1X NAC")
        if not item.get("cgnat_natt_failover_tested", False):
            risk += 20
            notes.append("Untested CGNAT NAT-T failover risks broken IPsec tunnels when primary fiber actually drops")
        if not item.get("metered_qos_billshock_guard", False):
            risk += 15
            notes.append("Missing QoS throttling lets OS updates/backups saturate metered 5G/LEO failover circuits")
        if not item.get("failover_modem_tamper_siem", False):
            risk += 10
            notes.append("WAN failover transitions and SIM/modem tamper alerts not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "backup_wan_site": str(item.get("backup_wan_site", "unknown")),
            "backup_wan_stack": str(item.get("backup_wan_stack", "unknown")),
            "mandatory_ipsec_overlay_no_breakout": bool(item.get("mandatory_ipsec_overlay_no_breakout", False)),
            "cgnat_natt_failover_tested": bool(item.get("cgnat_natt_failover_tested", False)),
            "modem_local_wifi_hotspot_disabled": bool(item.get("modem_local_wifi_hotspot_disabled", False)),
            "metered_qos_billshock_guard": bool(item.get("metered_qos_billshock_guard", False)),
            "failover_modem_tamper_siem": bool(item.get("failover_modem_tamper_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_leo_satellite_starlink_cellular_5g_backup_wan_ipsec_auditor",
        "standards": ["NIST SP 800-53 SC-8/CP-8", "Enterprise Resilient Backup WAN Standard"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise LEO Satellite (Starlink) & 5G/LTE Backup WAN Overlay IPsec Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Backup WAN Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Backup WAN Site | Stack | IPsec Overlay | NAT-T Tested | No Modem Wi-Fi | Metered QoS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['backup_wan_site']} | {r['backup_wan_stack']} | "
            f"{'Yes' if r['mandatory_ipsec_overlay_no_breakout'] else 'No'} | "
            f"{'Yes' if r['cgnat_natt_failover_tested'] else 'No'} | "
            f"{'Yes' if r['modem_local_wifi_hotspot_disabled'] else 'No'} | "
            f"{'Yes' if r['metered_qos_billshock_guard'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/leo-satcom-5g-backup-wan-ipsec-sec/audit")
async def api_audit_leo_wan(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_leo_satcom_5g_backup_wan(body.get("items"))


@router.post("/network/leo-satcom-5g-backup-wan-ipsec-sec.md", response_class=PlainTextResponse)
async def md_audit_leo_wan(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_leo_satcom_5g_backup_wan(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
