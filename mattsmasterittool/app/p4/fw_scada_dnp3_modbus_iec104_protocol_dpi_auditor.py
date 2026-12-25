"""Industrial SCADA Protocol DPI (Modbus / DNP3 / IEC-104) Firewall Auditor.

Evaluates OT/ICS industrial firewalls for L7 protocol deep packet inspection
blocking unauthorized Modbus/IEC-104 write and program-download commands,
DNP3 Secure Authentication/TLS, unidirectional historian data diodes, zero
direct IT-to-PLC sessions, and OT SOC IDS alerting.
Aligned with NIST SP 800-82r3, IEC 62443-3-3, and NERC CIP-005.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SCADA_DPI = [
    ("scada_zone", "OT/ICS SCADA conduit or substation firewall zone name", "text"),
    ("ot_protocols", "Protocols (Modbus TCP, DNP3, IEC-104, OPC-UA)", "text"),
    ("l7_write_cmd_dpi_locked", "OT NGFW L7 DPI blocks unauthorized write/coil/program-download codes", "bool"),
    ("dnp3_sav5_tls_enforced", "DNP3 Secure Auth (SAv5) or TLS wrapper enforced on WAN telemetry", "bool"),
    ("historian_unidirectional", "Historian telemetry uses unidirectional data-diode or DMZ broker", "bool"),
    ("zero_it_to_plc_direct", "Zero direct corporate IT-to-PLC/RTU sessions permitted", "bool"),
    ("ot_ids_alerts_soc", "Passive OT IDS (Nozomi/Claroty/Dragos) streams alerts to SOC", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SCADA protocol DPI findings", "text"),
]

_DEMO_SCADA = [
    {
        "scada_zone": "substation-alpha-ot-dpi-conduit",
        "ot_protocols": "DNP3-TLS + Modbus TCP DPI",
        "l7_write_cmd_dpi_locked": True,
        "dnp3_sav5_tls_enforced": True,
        "historian_unidirectional": True,
        "zero_it_to_plc_direct": True,
        "ot_ids_alerts_soc": True,
    },
    {
        "scada_zone": "plant-legacy-port502-any",
        "ot_protocols": "Cleartext Modbus TCP / IEC-104",
        "l7_write_cmd_dpi_locked": False,
        "dnp3_sav5_tls_enforced": False,
        "historian_unidirectional": False,
        "zero_it_to_plc_direct": False,
        "ot_ids_alerts_soc": False,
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


def audit_scada_protocol_dpi(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SCADA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("l7_write_cmd_dpi_locked", False):
            risk += 30
            notes.append("Firewall allows raw TCP/502 or IEC-104 without L7 write-command DPI")
        if not item.get("dnp3_sav5_tls_enforced", False):
            risk += 20
            notes.append("WAN SCADA telemetry lacks DNP3 SAv5 or TLS authentication")
        if not item.get("historian_unidirectional", False):
            risk += 15
            notes.append("Historian replication bypasses DMZ broker or unidirectional diode")
        if not item.get("zero_it_to_plc_direct", False):
            risk += 20
            notes.append("Direct corporate IT-to-PLC/RTU firewall rules detected")
        if not item.get("ot_ids_alerts_soc", False):
            risk += 15
            notes.append("No passive OT protocol IDS alerting connected to SOC")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "scada_zone": str(item.get("scada_zone", "unknown")),
            "ot_protocols": str(item.get("ot_protocols", "unknown")),
            "l7_write_cmd_dpi_locked": bool(item.get("l7_write_cmd_dpi_locked", False)),
            "dnp3_sav5_tls_enforced": bool(item.get("dnp3_sav5_tls_enforced", False)),
            "historian_unidirectional": bool(item.get("historian_unidirectional", False)),
            "zero_it_to_plc_direct": bool(item.get("zero_it_to_plc_direct", False)),
            "ot_ids_alerts_soc": bool(item.get("ot_ids_alerts_soc", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_scada_dnp3_modbus_iec104_protocol_dpi_auditor",
        "standards": ["NIST SP 800-82r3", "IEC 62443-3-3", "NERC CIP-005"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Industrial SCADA Protocol DPI (Modbus / DNP3 / IEC-104) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SCADA Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Protocols | L7 Write DPI | DNP3 TLS | Diode/DMZ | No IT->PLC | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['scada_zone']} | {r['ot_protocols']} | "
            f"{'Yes' if r['l7_write_cmd_dpi_locked'] else 'No'} | "
            f"{'Yes' if r['dnp3_sav5_tls_enforced'] else 'No'} | "
            f"{'Yes' if r['historian_unidirectional'] else 'No'} | "
            f"{'Yes' if r['zero_it_to_plc_direct'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/scada-dnp3-modbus-iec104-dpi/audit")
async def api_audit_scada_dpi(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_scada_protocol_dpi(body.get("items"))


@router.post("/network/scada-dnp3-modbus-iec104-dpi.md", response_class=PlainTextResponse)
async def md_audit_scada_dpi(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_scada_protocol_dpi(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
