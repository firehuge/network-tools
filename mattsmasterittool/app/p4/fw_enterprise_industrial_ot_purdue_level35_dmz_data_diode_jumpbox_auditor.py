"""Enterprise Industrial OT / ICS Purdue Level 3.5 IDMZ, Data-Diode & Jump-Host Auditor.

Evaluates industrial SCADA/ICS environments against Purdue Model & IEC 62443
for strict Level 3.5 IDMZ terminating all IT-to-OT flows (zero direct L4-to-L1
routing), hardware unidirectional data-diode or brokered historian export,
MFA + session-recorded jump-host mediation for vendor/engineer OT access,
OT-aware DPI blocking unauthorized Modbus/DNP3/S7 write opcodes, and SIEM alerts.
Aligned with IEC 62443-3-3, NIST SP 800-82 Rev 3 & CISA ICS Advisories.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OT_IDMZ = [
    ("ot_plant_site", "Industrial OT / SCADA plant site or Purdue Level 3.5 IDMZ zone", "text"),
    ("ot_security_stack", "OT Firewall / Diode Stack (PAN-OS ICS, FortiGate Rugged, Owl Data Diode, Claroty)", "text"),
    ("purdue_l35_idmz_terminates_all", "Purdue Level 3.5 IDMZ strictly terminates all IT-to-OT sessions (zero direct L4->L2/L1)", "bool"),
    ("data_diode_or_brokered_historian", "Telemetry exports traverse hardware data-diode or read-only IDMZ historian replica", "bool"),
    ("mfa_recorded_jumpbox_remote_ot", "Vendor & engineer OT remote access mediated by MFA + video-recorded IDMZ jump-host", "bool"),
    ("ics_dpi_blocks_unauth_writes", "OT-aware firewall DPI blocks unauthorized Modbus/DNP3/S7/OPC-UA write opcodes", "bool"),
    ("ot_plc_anomalies_siem", "Unauthorized PLC firmware/program changes and IDMZ boundary drops alert SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified OT Purdue Level 3.5 IDMZ, data-diode & jump-host findings", "text"),
]

_DEMO_OT_IDMZ = [
    {
        "ot_plant_site": "plant-01-purdue-l35-idmz-diode",
        "ot_security_stack": "PAN-OS Rugged L3.5 IDMZ + Owl Data Diode + Recorded Jump-Host + Claroty",
        "purdue_l35_idmz_terminates_all": True,
        "data_diode_or_brokered_historian": True,
        "mfa_recorded_jumpbox_remote_ot": True,
        "ics_dpi_blocks_unauth_writes": True,
        "ot_plc_anomalies_siem": True,
    },
    {
        "ot_plant_site": "substation-flat-it-ot-vendor-vpn",
        "ot_security_stack": "Flat IT-to-PLC Routed VLAN (Direct Vendor VPN / Uninspected Modbus TCP)",
        "purdue_l35_idmz_terminates_all": False,
        "data_diode_or_brokered_historian": False,
        "mfa_recorded_jumpbox_remote_ot": False,
        "ics_dpi_blocks_unauth_writes": False,
        "ot_plc_anomalies_siem": False,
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


def audit_ot_purdue_l35_idmz_diode(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OT_IDMZ
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("purdue_l35_idmz_terminates_all", False):
            risk += 30
            notes.append("Direct IT-to-PLC routing bypasses Purdue Level 3.5 IDMZ (ransomware safety risk)")
        if not item.get("mfa_recorded_jumpbox_remote_ot", False):
            risk += 25
            notes.append("Direct vendor VPN to OT lacks MFA and recorded IDMZ jump-host mediation")
        if not item.get("ics_dpi_blocks_unauth_writes", False):
            risk += 20
            notes.append("Uninspected Modbus/DNP3/S7 traffic allows unauthorized PLC register writes")
        if not item.get("data_diode_or_brokered_historian", False):
            risk += 15
            notes.append("Bidirectional IT historian queries directly into Level 2 control network")
        if not item.get("ot_plc_anomalies_siem", False):
            risk += 10
            notes.append("OT IDS/PLC firmware-change anomalies not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ot_plant_site": str(item.get("ot_plant_site", "unknown")),
            "ot_security_stack": str(item.get("ot_security_stack", "unknown")),
            "purdue_l35_idmz_terminates_all": bool(item.get("purdue_l35_idmz_terminates_all", False)),
            "data_diode_or_brokered_historian": bool(item.get("data_diode_or_brokered_historian", False)),
            "mfa_recorded_jumpbox_remote_ot": bool(item.get("mfa_recorded_jumpbox_remote_ot", False)),
            "ics_dpi_blocks_unauth_writes": bool(item.get("ics_dpi_blocks_unauth_writes", False)),
            "ot_plc_anomalies_siem": bool(item.get("ot_plc_anomalies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_industrial_ot_purdue_level35_dmz_data_diode_jumpbox_auditor",
        "standards": ["IEC 62443-3-3", "NIST SP 800-82 Rev 3 (OT/ICS)", "Purdue Level 3.5 IDMZ"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Industrial OT / ICS Purdue Level 3.5 IDMZ, Data-Diode & Jump-Host Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OT Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| OT Site | Security Stack | L3.5 IDMZ | Diode/Hist | MFA Jump | ICS DPI | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ot_plant_site']} | {r['ot_security_stack']} | "
            f"{'Yes' if r['purdue_l35_idmz_terminates_all'] else 'No'} | "
            f"{'Yes' if r['data_diode_or_brokered_historian'] else 'No'} | "
            f"{'Yes' if r['mfa_recorded_jumpbox_remote_ot'] else 'No'} | "
            f"{'Yes' if r['ics_dpi_blocks_unauth_writes'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ot-purdue-l35-dmz-data-diode/audit")
async def api_audit_ot_idmz(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ot_purdue_l35_idmz_diode(body.get("items"))


@router.post("/network/ot-purdue-l35-dmz-data-diode.md", response_class=PlainTextResponse)
async def md_audit_ot_idmz(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ot_purdue_l35_idmz_diode(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
