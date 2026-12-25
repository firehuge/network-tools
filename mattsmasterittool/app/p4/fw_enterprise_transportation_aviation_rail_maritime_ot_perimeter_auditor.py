"""Enterprise Transportation OT Perimeter (Aviation / Rail PTC / Maritime) Auditor.

Evaluates safety-critical transportation networks (Aviation ARINC 664/AFDX,
Rail Positive Train Control / CBTC signaling, Maritime NMEA 2000 / ECDIS) for
hardware unidirectional gateways separating safety-critical control buses from
passenger Wi-Fi & crew IT, zero direct cellular/satellite bridge into control
buses, GNSS/AIS spoofing anomaly detection, and OT-SOC SIEM correlation.
Aligned with TSA Rail/Aviation Security Directives, IMO MSC-FAL & IEC 62443.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TRANSPORT_OT = [
    ("transport_ot_domain", "Enterprise Transportation OT perimeter domain (Aviation / Rail / Maritime)", "text"),
    ("transport_ot_stack", "Transport OT Stack (Rail PTC/CBTC, Aviation ARINC 664, Maritime ECDIS/NMEA)", "text"),
    ("safety_bus_passenger_airgapped", "Safety-critical navigation/signaling bus strictly isolated from passenger Wi-Fi & crew IT", "bool"),
    ("unidirectional_telemetry_diode", "Hardware data diode / unidirectional gateway enforces one-way telemetry export only", "bool"),
    ("zero_direct_sat_cell_to_ot", "Zero direct cellular/VSAT/Starlink routing permitted into safety control bus", "bool"),
    ("gnss_ais_spoof_anomaly_active", "Multi-constellation GNSS / AIS anti-spoofing & timing-drift detection active", "bool"),
    ("transport_ot_tamper_siem", "OT boundary drops, maintenance-port plugs & GNSS spoof alarms alert OT-SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Transportation OT network perimeter findings", "text"),
]

_DEMO_TRANSPORT = [
    {
        "transport_ot_domain": "prod-rail-ptc-signaling-diode-enclave",
        "transport_ot_stack": "Rail PTC/CBTC + Optical Data Diode (Air-Gapped from Passenger Wi-Fi + GNSS Guard)",
        "safety_bus_passenger_airgapped": True,
        "unidirectional_telemetry_diode": True,
        "zero_direct_sat_cell_to_ot": True,
        "gnss_ais_spoof_anomaly_active": True,
        "transport_ot_tamper_siem": True,
    },
    {
        "transport_ot_domain": "legacy-shared-vessel-vsat-ecdis-lan",
        "transport_ot_stack": "Shared Maritime Bridge LAN (ECDIS + Crew Wi-Fi on Same Router / Direct VSAT NAT)",
        "safety_bus_passenger_airgapped": False,
        "unidirectional_telemetry_diode": False,
        "zero_direct_sat_cell_to_ot": False,
        "gnss_ais_spoof_anomaly_active": False,
        "transport_ot_tamper_siem": False,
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


def audit_transportation_ot_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TRANSPORT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("safety_bus_passenger_airgapped", False):
            risk += 30
            notes.append("Safety-critical signaling/navigation bus shares infrastructure with passenger/crew Wi-Fi, violating TSA & IMO mandates")
        if not item.get("zero_direct_sat_cell_to_ot", False):
            risk += 25
            notes.append("Direct satellite or cellular routing into transportation OT buses exposes kinetic control systems to remote takeover")
        if not item.get("unidirectional_telemetry_diode", False):
            risk += 20
            notes.append("Bidirectional telemetry links without a hardware data diode allow inbound pivot paths from IT to OT")
        if not item.get("gnss_ais_spoof_anomaly_active", False):
            risk += 15
            notes.append("Missing GNSS/AIS anti-spoofing leaves navigation and PTC timing vulnerable to RF spoofing")
        if not item.get("transport_ot_tamper_siem", False):
            risk += 10
            notes.append("OT perimeter violations and physical maintenance-port plugs are not alerted in OT-SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "transport_ot_domain": str(item.get("transport_ot_domain", "unknown")),
            "transport_ot_stack": str(item.get("transport_ot_stack", "unknown")),
            "safety_bus_passenger_airgapped": bool(item.get("safety_bus_passenger_airgapped", False)),
            "unidirectional_telemetry_diode": bool(item.get("unidirectional_telemetry_diode", False)),
            "zero_direct_sat_cell_to_ot": bool(item.get("zero_direct_sat_cell_to_ot", False)),
            "gnss_ais_spoof_anomaly_active": bool(item.get("gnss_ais_spoof_anomaly_active", False)),
            "transport_ot_tamper_siem": bool(item.get("transport_ot_tamper_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_transportation_aviation_rail_maritime_ot_perimeter_auditor",
        "standards": ["TSA Rail/Aviation Security Directives", "IMO MSC-FAL.1/Circ.3", "IEC 62443"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Transportation OT Perimeter (Aviation / Rail / Maritime) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Transport OT Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Transport Domain | OT Stack | Air-Gapped | Data Diode | No Sat->OT | GNSS Guard | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['transport_ot_domain']} | {r['transport_ot_stack']} | "
            f"{'Yes' if r['safety_bus_passenger_airgapped'] else 'No'} | "
            f"{'Yes' if r['unidirectional_telemetry_diode'] else 'No'} | "
            f"{'Yes' if r['zero_direct_sat_cell_to_ot'] else 'No'} | "
            f"{'Yes' if r['gnss_ais_spoof_anomaly_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/transport-aviation-rail-maritime-ot-sec/audit")
async def api_audit_transport_ot(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_transportation_ot_perimeter(body.get("items"))


@router.post("/network/transport-aviation-rail-maritime-ot-sec.md", response_class=PlainTextResponse)
async def md_audit_transport_ot(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_transportation_ot_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
