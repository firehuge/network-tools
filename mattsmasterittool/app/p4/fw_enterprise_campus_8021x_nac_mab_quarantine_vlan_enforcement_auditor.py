"""Enterprise Campus 802.1X NAC, Closed-Mode Enforcement & Rogue-Port Quarantine Auditor.

Evaluates campus NAC (Cisco ISE, Aruba ClearPass, Forescout, PacketFence) for
802.1X EAP-TLS Closed-Mode enforcement, profiled MAB with dynamic dACL/SGT for
IoT/printers, automated CoA quarantine VLAN on EDR alerts, shutdown of unused
switchports, and SIEM rogue-port/auth-failure alerting.
Aligned with NIST SP 800-53 AC-18 / IA-3, Zero Trust Architecture (SP 800-207).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NAC_8021X = [
    ("campus_nac_site", "Enterprise campus building or NAC policy domain", "text"),
    ("nac_platform", "NAC Platform (Cisco ISE, Aruba ClearPass, Forescout, PacketFence)", "text"),
    ("dot1x_eaptls_closed_mode", "Wired & wireless ports enforce 802.1X EAP-TLS in Closed Mode (not Monitor-Only)", "bool"),
    ("mab_profiled_with_dacl_sgt", "IoT/printer MAB endpoints profiled and restricted by dynamic dACL/SGT", "bool"),
    ("auto_coa_quarantine_edr", "Automated RADIUS CoA shifts compromised/rogue endpoints to Quarantine VLAN", "bool"),
    ("unused_ports_shut_blackhole", "Unused wall-jack switchports administratively shut down in blackhole VLAN", "bool"),
    ("nac_rogue_alerts_siem", "802.1X auth failures, MAC-spoof anomalies and CoA quarantines sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified campus 802.1X NAC & port-quarantine findings", "text"),
]

_DEMO_NAC = [
    {
        "campus_nac_site": "hq-campus-ise-closed-mode",
        "nac_platform": "Cisco ISE 3.3 (802.1X EAP-TLS Closed Mode + TrustSec SGT + EDR CoA)",
        "dot1x_eaptls_closed_mode": True,
        "mab_profiled_with_dacl_sgt": True,
        "auto_coa_quarantine_edr": True,
        "unused_ports_shut_blackhole": True,
        "nac_rogue_alerts_siem": True,
    },
    {
        "campus_nac_site": "branch-open-walljacks-monitor-only",
        "nac_platform": "Unauthenticated Switchports (Monitor-Only / Open Conference Jacks)",
        "dot1x_eaptls_closed_mode": False,
        "mab_profiled_with_dacl_sgt": False,
        "auto_coa_quarantine_edr": False,
        "unused_ports_shut_blackhole": False,
        "nac_rogue_alerts_siem": False,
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


def audit_campus_8021x_nac_closed_mode(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NAC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dot1x_eaptls_closed_mode", False):
            risk += 30
            notes.append("Campus ports in Monitor-Only or open mode allow rogue laptops to plug in")
        if not item.get("mab_profiled_with_dacl_sgt", False):
            risk += 25
            notes.append("Unscoped MAB allows MAC-spoofing printers/phones to reach full corp LAN")
        if not item.get("auto_coa_quarantine_edr", False):
            risk += 20
            notes.append("No automated RADIUS CoA quarantine VLAN integration with EDR/SOC")
        if not item.get("unused_ports_shut_blackhole", False):
            risk += 15
            notes.append("Unused conference/lobby wall jacks remain live on production VLAN")
        if not item.get("nac_rogue_alerts_siem", False):
            risk += 10
            notes.append("802.1X failures and rogue MAC-spoof attempts not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "campus_nac_site": str(item.get("campus_nac_site", "unknown")),
            "nac_platform": str(item.get("nac_platform", "unknown")),
            "dot1x_eaptls_closed_mode": bool(item.get("dot1x_eaptls_closed_mode", False)),
            "mab_profiled_with_dacl_sgt": bool(item.get("mab_profiled_with_dacl_sgt", False)),
            "auto_coa_quarantine_edr": bool(item.get("auto_coa_quarantine_edr", False)),
            "unused_ports_shut_blackhole": bool(item.get("unused_ports_shut_blackhole", False)),
            "nac_rogue_alerts_siem": bool(item.get("nac_rogue_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_campus_8021x_nac_mab_quarantine_vlan_enforcement_auditor",
        "standards": ["NIST SP 800-53 AC-18/IA-3", "NIST SP 800-207 Zero Trust"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Campus 802.1X NAC, Closed-Mode Enforcement & Rogue-Port Quarantine Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Campus NAC Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Campus Site | NAC Platform | 802.1X Closed | MAB dACL | EDR CoA | Ports Shut | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['campus_nac_site']} | {r['nac_platform']} | "
            f"{'Yes' if r['dot1x_eaptls_closed_mode'] else 'No'} | "
            f"{'Yes' if r['mab_profiled_with_dacl_sgt'] else 'No'} | "
            f"{'Yes' if r['auto_coa_quarantine_edr'] else 'No'} | "
            f"{'Yes' if r['unused_ports_shut_blackhole'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/campus-8021x-nac-closed-mode/audit")
async def api_audit_nac_8021x(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_campus_8021x_nac_closed_mode(body.get("items"))


@router.post("/network/campus-8021x-nac-closed-mode.md", response_class=PlainTextResponse)
async def md_audit_nac_8021x(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_campus_8021x_nac_closed_mode(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
