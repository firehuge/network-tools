"""Enterprise Satellite (LEO/Starlink) & Private 5G/LTE WAN Failover Security Auditor.

Evaluates non-terrestrial & cellular WAN failover links (Starlink Business,
Cradlepoint 5G, Peplink, Private CBRS 5G) for mandatory IPsec/WireGuard overlay
encryption, SIM IMEI-lock + private APN isolation, sub-30s SD-WAN failover,
bypass-mode modem hardening (no default Wi-Fi), and SIEM WAN-failover alerting.
Aligned with NIST SP 800-53 CP-8 / SC-8 and CISA 5G/Satellite Edge Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_LEO_5G_WAN = [
    ("remote_wan_site", "Remote site, branch or mobile command WAN failover link", "text"),
    ("wan_transport", "Transport Stack (Starlink Business Bypass, Cradlepoint 5G, Private CBRS 5G)", "text"),
    ("mandatory_ipsec_wg_overlay", "100% of LEO/5G WAN traffic wrapped in IPsec/WireGuard SD-WAN overlay tunnel", "bool"),
    ("sim_imei_lock_private_apn", "Cellular SIMs locked to device IMEI with dedicated private enterprise APN", "bool"),
    ("modem_bypass_no_default_wifi", "Dish/modem in bridge/bypass mode with default consumer Wi-Fi & local HTTP disabled", "bool"),
    ("auto_failover_tested_under_30s", "Automated SD-WAN failover/failback verified under 30 seconds in quarterly test", "bool"),
    ("wan_failover_sim_alerts_siem", "WAN failover events, GPS-jamming and unauthorized SIM swaps alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified LEO satellite & 5G/LTE WAN failover security findings", "text"),
]

_DEMO_LEO = [
    {
        "remote_wan_site": "remote-substation-starlink-5g-dual",
        "wan_transport": "Starlink Business Bypass + Cradlepoint 5G Private APN (IPsec Overlay)",
        "mandatory_ipsec_wg_overlay": True,
        "sim_imei_lock_private_apn": True,
        "modem_bypass_no_default_wifi": True,
        "auto_failover_tested_under_30s": True,
        "wan_failover_sim_alerts_siem": True,
    },
    {
        "remote_wan_site": "field-trailer-open-lte-hotspot",
        "wan_transport": "Consumer LTE/Satellite Router (Default Wi-Fi Active / Cleartext Breakout)",
        "mandatory_ipsec_wg_overlay": False,
        "sim_imei_lock_private_apn": False,
        "modem_bypass_no_default_wifi": False,
        "auto_failover_tested_under_30s": False,
        "wan_failover_sim_alerts_siem": False,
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


def audit_leo_5g_wan_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_LEO
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mandatory_ipsec_wg_overlay", False):
            risk += 30
            notes.append("Unencrypted breakout over carrier/satellite transport bypasses corporate firewall")
        if not item.get("modem_bypass_no_default_wifi", False):
            risk += 25
            notes.append("Satellite/5G router broadcasts consumer Wi-Fi or exposes local management UI")
        if not item.get("sim_imei_lock_private_apn", False):
            risk += 20
            notes.append("Unlocked SIM on public carrier APN risks physical SIM theft and unauthorized access")
        if not item.get("auto_failover_tested_under_30s", False):
            risk += 15
            notes.append("WAN failover under 30s not verified in quarterly continuity test")
        if not item.get("wan_failover_sim_alerts_siem", False):
            risk += 10
            notes.append("WAN failover transitions and SIM/modem anomalies not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "remote_wan_site": str(item.get("remote_wan_site", "unknown")),
            "wan_transport": str(item.get("wan_transport", "unknown")),
            "mandatory_ipsec_wg_overlay": bool(item.get("mandatory_ipsec_wg_overlay", False)),
            "sim_imei_lock_private_apn": bool(item.get("sim_imei_lock_private_apn", False)),
            "modem_bypass_no_default_wifi": bool(item.get("modem_bypass_no_default_wifi", False)),
            "auto_failover_tested_under_30s": bool(item.get("auto_failover_tested_under_30s", False)),
            "wan_failover_sim_alerts_siem": bool(item.get("wan_failover_sim_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_satellite_starlink_cellular_5g_wan_failover_security_auditor",
        "standards": ["NIST SP 800-53 CP-8/SC-8", "CISA 5G & Satellite Edge Guidance"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Satellite (LEO/Starlink) & Private 5G/LTE WAN Failover Security Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Remote WAN Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Remote Site | Transport | IPsec/WG | SIM/APN | Bypass Mode | <30s Test | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['remote_wan_site']} | {r['wan_transport']} | "
            f"{'Yes' if r['mandatory_ipsec_wg_overlay'] else 'No'} | "
            f"{'Yes' if r['sim_imei_lock_private_apn'] else 'No'} | "
            f"{'Yes' if r['modem_bypass_no_default_wifi'] else 'No'} | "
            f"{'Yes' if r['auto_failover_tested_under_30s'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/leo-sat-5g-wan-failover-sec/audit")
async def api_audit_leo_5g_wan(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_leo_5g_wan_failover(body.get("items"))


@router.post("/network/leo-sat-5g-wan-failover-sec.md", response_class=PlainTextResponse)
async def md_audit_leo_5g_wan(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_leo_5g_wan_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
