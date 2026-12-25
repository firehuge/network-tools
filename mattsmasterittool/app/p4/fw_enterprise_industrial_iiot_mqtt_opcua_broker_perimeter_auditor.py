"""Enterprise IIoT / OT Broker Perimeter (OPC-UA / MQTT-TLS / Historian DMZ) Auditor.

Evaluates Purdue Level 3.5 OT DMZ brokers and historians for mutual X.509 cert
auth on OPC-UA (SignAndEncrypt) and MQTT-TLS (8883, zero plaintext 1883), strict
topic/node write-back prevention, dual-firewall or data-diode Level 3.5
isolation, and SIEM OT-broker anomaly alerting.
Aligned with IEC 62443-3-3, NIST SP 800-82 Rev 3, and OPC Foundation Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IIOT_DMZ = [
    ("ot_broker_zone", "Purdue Level 3.5 IIoT broker or historian DMZ zone", "text"),
    ("broker_stack", "Stack (HiveMQ Enterprise, Kepware OPC-UA, AVEVA PI Historian, Owl Diode)", "text"),
    ("opcua_mqtt_mtls_enforced", "OPC-UA enforces SignAndEncrypt + MQTT enforces TLS 1.3 mTLS (port 1883 closed)", "bool"),
    ("plc_writeback_acls_blocked", "IT analytics subscribers strictly read-only; zero write-back to Level 1/2 PLCs", "bool"),
    ("purdue_l35_diode_or_dualfw", "Level 3.5 DMZ terminates all IT-to-OT flows via dual-firewall or data diode", "bool"),
    ("device_cert_pinning_active", "IIoT edge gateways authenticate via private PKI X.509 certs (no shared secrets)", "bool"),
    ("ot_broker_anomalies_siem", "Unauthorized OPC-UA writes and rogue MQTT subscriptions alerted in OT SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IIoT / OPC-UA / MQTT broker perimeter findings", "text"),
]

_DEMO_IIOT = [
    {
        "ot_broker_zone": "plant1-l35-historian-mqtt-dmz",
        "broker_stack": "Kepware OPC-UA SignAndEncrypt + HiveMQ mTLS + Dual FW",
        "opcua_mqtt_mtls_enforced": True,
        "plc_writeback_acls_blocked": True,
        "purdue_l35_diode_or_dualfw": True,
        "device_cert_pinning_active": True,
        "ot_broker_anomalies_siem": True,
    },
    {
        "ot_broker_zone": "line3-plaintext-mqtt-1883-open",
        "broker_stack": "Unauthenticated Mosquitto 1883 Bridged to Corp IT",
        "opcua_mqtt_mtls_enforced": False,
        "plc_writeback_acls_blocked": False,
        "purdue_l35_diode_or_dualfw": False,
        "device_cert_pinning_active": False,
        "ot_broker_anomalies_siem": False,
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


def audit_iiot_opcua_mqtt_dmz(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IIOT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("opcua_mqtt_mtls_enforced", False):
            risk += 25
            notes.append("OPC-UA runs None/Sign-only or plaintext MQTT port 1883 is exposed")
        if not item.get("plc_writeback_acls_blocked", False):
            risk += 30
            notes.append("IT-side MQTT/OPC-UA subscribers can issue write commands to Level 1/2 PLCs")
        if not item.get("purdue_l35_diode_or_dualfw", False):
            risk += 20
            notes.append("IT systems connect directly to OT controllers bypassing Purdue Level 3.5 DMZ")
        if not item.get("device_cert_pinning_active", False):
            risk += 15
            notes.append("IIoT gateways rely on static shared passwords instead of X.509 client certs")
        if not item.get("ot_broker_anomalies_siem", False):
            risk += 10
            notes.append("Rogue MQTT subscriptions and unauthorized OPC-UA writes not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ot_broker_zone": str(item.get("ot_broker_zone", "unknown")),
            "broker_stack": str(item.get("broker_stack", "unknown")),
            "opcua_mqtt_mtls_enforced": bool(item.get("opcua_mqtt_mtls_enforced", False)),
            "plc_writeback_acls_blocked": bool(item.get("plc_writeback_acls_blocked", False)),
            "purdue_l35_diode_or_dualfw": bool(item.get("purdue_l35_diode_or_dualfw", False)),
            "device_cert_pinning_active": bool(item.get("device_cert_pinning_active", False)),
            "ot_broker_anomalies_siem": bool(item.get("ot_broker_anomalies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_industrial_iiot_mqtt_opcua_broker_perimeter_auditor",
        "standards": ["IEC 62443-3-3", "NIST SP 800-82 Rev 3", "OPC Foundation Security"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IIoT / OT Broker Perimeter (OPC-UA / MQTT-TLS / Historian DMZ) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OT Broker Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Stack | mTLS/SignEnc | Block Write | L3.5 DMZ | Cert Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ot_broker_zone']} | {r['broker_stack']} | "
            f"{'Yes' if r['opcua_mqtt_mtls_enforced'] else 'No'} | "
            f"{'Yes' if r['plc_writeback_acls_blocked'] else 'No'} | "
            f"{'Yes' if r['purdue_l35_diode_or_dualfw'] else 'No'} | "
            f"{'Yes' if r['device_cert_pinning_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/iiot-opcua-mqtt-broker-historian-dmz/audit")
async def api_audit_iiot_dmz(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_iiot_opcua_mqtt_dmz(body.get("items"))


@router.post("/network/iiot-opcua-mqtt-broker-historian-dmz.md", response_class=PlainTextResponse)
async def md_audit_iiot_dmz(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_iiot_opcua_mqtt_dmz(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
