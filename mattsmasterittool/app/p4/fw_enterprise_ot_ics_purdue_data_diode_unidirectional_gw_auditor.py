"""Enterprise OT/ICS Purdue Level 3.5 Data-Diode & Unidirectional Gateway Auditor.

Evaluates critical-infrastructure OT/ICS boundaries (Waterfall, Owl Cyber
Defense, Fox-IT, industrial DMZ firewalls) for hardware unidirectional data
diodes or strict Purdue L3.5 DMZ protocol breaks, zero direct IT-to-PLC routes,
zero internet-routable OT hosts, time-boxed MFA vendor jump hosts, and SIEM
OT-boundary alerting.
Aligned with IEC 62443-3-3, NIST SP 800-82 Rev 3, and NERC CIP-005.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OT_DIODE = [
    ("ot_boundary", "OT/ICS plant site or Purdue Level 3.5 boundary zone", "text"),
    ("isolation_tech", "Tech (Waterfall Unidirectional GW, Owl Data Diode, Dual-FW L3.5 DMZ)", "text"),
    ("unidir_diode_or_l35_break", "Hardware optical data diode or strict L3.5 DMZ protocol break enforced", "bool"),
    ("zero_direct_it_to_plc_path", "Zero direct routed or NAT paths between L4 corporate IT and L1/L2 PLCs", "bool"),
    ("zero_internet_routable_ot", "Zero OT/SCADA HMIs, RTUs or engineering stations reachable from internet", "bool"),
    ("timeboxed_mfa_vendor_jump", "Vendor remote OT maintenance requires time-boxed approval + MFA jump host", "bool"),
    ("ot_boundary_alerts_siem", "Unauthorized L3.5 crossings and ICS protocol anomalies streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified OT/ICS Purdue L3.5 data-diode & boundary findings", "text"),
]

_DEMO_OT = [
    {
        "ot_boundary": "substation-alpha-purdue-l35-diode",
        "isolation_tech": "Waterfall Unidirectional Optical Diode + L3.5 Historian DMZ",
        "unidir_diode_or_l35_break": True,
        "zero_direct_it_to_plc_path": True,
        "zero_internet_routable_ot": True,
        "timeboxed_mfa_vendor_jump": True,
        "ot_boundary_alerts_siem": True,
    },
    {
        "ot_boundary": "legacy-plant-flat-it-ot-bridge",
        "isolation_tech": "Dual-Homed Historian PC Bridging Corp LAN to PLC VLAN",
        "unidir_diode_or_l35_break": False,
        "zero_direct_it_to_plc_path": False,
        "zero_internet_routable_ot": False,
        "timeboxed_mfa_vendor_jump": False,
        "ot_boundary_alerts_siem": False,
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


def audit_ot_purdue_data_diode(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_internet_routable_ot", False):
            risk += 30
            notes.append("OT/SCADA assets exposed to internet routing (critical ransomware/safety risk)")
        if not item.get("zero_direct_it_to_plc_path", False):
            risk += 25
            notes.append("Direct IT-to-PLC routed/dual-homed path violates Purdue L3.5 isolation")
        if not item.get("unidir_diode_or_l35_break", False):
            risk += 20
            notes.append("Telemetry replication lacks unidirectional diode or strict L3.5 protocol break")
        if not item.get("timeboxed_mfa_vendor_jump", False):
            risk += 15
            notes.append("Always-on vendor VPN/TeamViewer bypasses time-boxed MFA OT jump host")
        if not item.get("ot_boundary_alerts_siem", False):
            risk += 10
            notes.append("OT boundary crossing alerts not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ot_boundary": str(item.get("ot_boundary", "unknown")),
            "isolation_tech": str(item.get("isolation_tech", "unknown")),
            "unidir_diode_or_l35_break": bool(item.get("unidir_diode_or_l35_break", False)),
            "zero_direct_it_to_plc_path": bool(item.get("zero_direct_it_to_plc_path", False)),
            "zero_internet_routable_ot": bool(item.get("zero_internet_routable_ot", False)),
            "timeboxed_mfa_vendor_jump": bool(item.get("timeboxed_mfa_vendor_jump", False)),
            "ot_boundary_alerts_siem": bool(item.get("ot_boundary_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ot_ics_purdue_data_diode_unidirectional_gw_auditor",
        "standards": ["IEC 62443-3-3", "NIST SP 800-82 Rev 3", "NERC CIP-005"],
        "total_boundaries": len(results),
        "critical_boundaries": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise OT/ICS Purdue Level 3.5 Data-Diode & Unidirectional Gateway Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OT Boundaries Audited:** {report['total_boundaries']} ({report['critical_boundaries']} critical)",
        "",
        "| Boundary | Isolation Tech | Diode/L3.5 | No IT->PLC | No Inet OT | Vendor Jump | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ot_boundary']} | {r['isolation_tech']} | "
            f"{'Yes' if r['unidir_diode_or_l35_break'] else 'No'} | "
            f"{'Yes' if r['zero_direct_it_to_plc_path'] else 'No'} | "
            f"{'Yes' if r['zero_internet_routable_ot'] else 'No'} | "
            f"{'Yes' if r['timeboxed_mfa_vendor_jump'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ot-purdue-data-diode-unidir-gw/audit")
async def api_audit_ot_diode(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ot_purdue_data_diode(body.get("items"))


@router.post("/network/ot-purdue-data-diode-unidir-gw.md", response_class=PlainTextResponse)
async def md_audit_ot_diode(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ot_purdue_data_diode(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
