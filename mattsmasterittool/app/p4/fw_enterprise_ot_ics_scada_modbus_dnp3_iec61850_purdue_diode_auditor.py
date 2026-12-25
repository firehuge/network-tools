"""Enterprise OT / ICS / SCADA Purdue Level 0-3 Deep-Packet FW & Data-Diode Auditor.

Evaluates critical-infrastructure OT/ICS firewalls (Claroty, Nozomi, Palo Alto
OT, FortiGate OT) for strict Purdue Level 3.5 IT/OT DMZ isolation (zero direct
IT-to-PLC routes), deep-packet ICS protocol enforcement blocking unauthorized
Modbus/DNP3/S7/IEC-61850 writes, unidirectional data-diode/historian proxy
export, MFA jump-host vendor remote access, and SIEM PLC-stop alerting.
Aligned with IEC 62443, NIST SP 800-82 Rev 3 & NERC CIP-005.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OT_SCADA = [
    ("ot_plant_enclave", "Enterprise OT / ICS / SCADA plant or substation Purdue firewall enclave", "text"),
    ("ot_security_stack", "OT Security Stack (Palo Alto OT, FortiGate OT, Claroty, Nozomi, Hardware Diode)", "text"),
    ("purdue_l35_dmz_zero_direct_plc", "Strict Purdue Level 3.5 IT/OT DMZ enforced with zero direct corporate-to-PLC routes", "bool"),
    ("ics_dpi_modbus_dnp3_write_lock", "Deep-packet ICS firewall blocks unauthorized Modbus/DNP3/S7/IEC-61850 writes & resets", "bool"),
    ("unidirectional_diode_or_hist_pxy", "Telemetry leaves OT via hardware data-diode or hardened L3.5 historian replication proxy", "bool"),
    ("mfa_jumphost_zero_modem_bypass", "Vendor OT remote access uses session-recorded MFA jump-host (zero cellular/TeamViewer modems)", "bool"),
    ("plc_stop_firmware_ot_siem", "Unauthorized PLC stop, logic-download and rogue OT-asset events alert OT/IT SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified OT/ICS SCADA Purdue segmentation, DPI & data-diode findings", "text"),
]

_DEMO_OT_SCADA = [
    {
        "ot_plant_enclave": "prod-substation-purdue-l35-diode-dpi",
        "ot_security_stack": "Palo Alto OT + Claroty + Owl Hardware Diode (L3.5 DMZ + Modbus/DNP3 DPI + MFA Jump)",
        "purdue_l35_dmz_zero_direct_plc": True,
        "ics_dpi_modbus_dnp3_write_lock": True,
        "unidirectional_diode_or_hist_pxy": True,
        "mfa_jumphost_zero_modem_bypass": True,
        "plc_stop_firmware_ot_siem": True,
    },
    {
        "ot_plant_enclave": "legacy-plant-flat-it-ot-cellular-modem",
        "ot_security_stack": "Flat IT/OT VLAN (Direct Corp->PLC / Uninspected Modbus TCP / Vendor Cellular Modem)",
        "purdue_l35_dmz_zero_direct_plc": False,
        "ics_dpi_modbus_dnp3_write_lock": False,
        "unidirectional_diode_or_hist_pxy": False,
        "mfa_jumphost_zero_modem_bypass": False,
        "plc_stop_firmware_ot_siem": False,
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


def audit_ot_ics_scada_purdue_diode(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OT_SCADA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("purdue_l35_dmz_zero_direct_plc", False):
            risk += 30
            notes.append("Direct IT-to-PLC reachability lets corporate ransomware immediately halt physical OT operations")
        if not item.get("ics_dpi_modbus_dnp3_write_lock", False):
            risk += 25
            notes.append("Uninspected Modbus/DNP3/S7 traffic allows unauthorized coil writes, breaker trips & logic wipes")
        if not item.get("mfa_jumphost_zero_modem_bypass", False):
            risk += 20
            notes.append("Dual-homed vendor modems/TeamViewer bypass IT/OT firewalls and create unmonitored entry backdoors")
        if not item.get("unidirectional_diode_or_hist_pxy", False):
            risk += 15
            notes.append("Bidirectional IT queries directly into OT historians widen the critical-infrastructure attack surface")
        if not item.get("plc_stop_firmware_ot_siem", False):
            risk += 10
            notes.append("Unauthorized PLC program changes and OT anomalies not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ot_plant_enclave": str(item.get("ot_plant_enclave", "unknown")),
            "ot_security_stack": str(item.get("ot_security_stack", "unknown")),
            "purdue_l35_dmz_zero_direct_plc": bool(item.get("purdue_l35_dmz_zero_direct_plc", False)),
            "ics_dpi_modbus_dnp3_write_lock": bool(item.get("ics_dpi_modbus_dnp3_write_lock", False)),
            "unidirectional_diode_or_hist_pxy": bool(item.get("unidirectional_diode_or_hist_pxy", False)),
            "mfa_jumphost_zero_modem_bypass": bool(item.get("mfa_jumphost_zero_modem_bypass", False)),
            "plc_stop_firmware_ot_siem": bool(item.get("plc_stop_firmware_ot_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ot_ics_scada_modbus_dnp3_iec61850_purdue_diode_auditor",
        "standards": ["IEC 62443", "NIST SP 800-82 Rev 3", "NERC CIP-005"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise OT / ICS / SCADA Purdue Level 0-3 Deep-Packet FW & Data-Diode Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OT Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| OT Enclave | Stack | L3.5 DMZ | ICS DPI | Diode/Hist | MFA Jump | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ot_plant_enclave']} | {r['ot_security_stack']} | "
            f"{'Yes' if r['purdue_l35_dmz_zero_direct_plc'] else 'No'} | "
            f"{'Yes' if r['ics_dpi_modbus_dnp3_write_lock'] else 'No'} | "
            f"{'Yes' if r['unidirectional_diode_or_hist_pxy'] else 'No'} | "
            f"{'Yes' if r['mfa_jumphost_zero_modem_bypass'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ot-ics-scada-purdue-diode-sec/audit")
async def api_audit_ot_scada(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ot_ics_scada_purdue_diode(body.get("items"))


@router.post("/network/ot-ics-scada-purdue-diode-sec.md", response_class=PlainTextResponse)
async def md_audit_ot_scada(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ot_ics_scada_purdue_diode(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
