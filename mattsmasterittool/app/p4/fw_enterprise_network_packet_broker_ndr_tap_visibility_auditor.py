"""Enterprise Network Packet Broker (NPB), Out-of-Band TAP & NDR Visibility Auditor.

Evaluates passive NDR/IDS visibility fabrics (Gigamon, Arista DANZ, Corelight/
Zeek, Vectra, Darktrace) for full north-south + core east-west optical TAP
coverage, TLS 1.3 decryption broker/JA4 metadata, <0.1% packet drop with
failsafe bypass, isolated OOB management, and SIEM NDR correlation.
Aligned with NIST SP 800-53 SI-4, CISA ZTMM 2.0 Visibility, and OMB M-21-31.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NPB_NDR = [
    ("visibility_fabric", "Data center NPB / TAP / NDR sensor fabric identifier", "text"),
    ("ndr_stack", "Stack (Gigamon GigaVUE + Corelight Zeek, Arista DANZ + Vectra NDR)", "text"),
    ("ns_ew_optical_tap_coverage", "Passive optical TAPs cover 100% of North-South perimeter & Core East-West links", "bool"),
    ("tls_decrypt_or_ja4_metadata", "NPB feeds decrypted TLS 1.3 mirror or JA4/SNI/cert metadata to NDR sensors", "bool"),
    ("packet_drop_below_01pct", "Sensor/NPB sustained packet drop <0.1% with hardware failsafe optical bypass", "bool"),
    ("npb_sensor_oob_isolated", "Packet broker and NDR sensor management interfaces isolated on OOB VLAN", "bool"),
    ("ndr_zeek_alerts_siem", "NDR detections, Zeek conn/DNS/SSL logs and drop alerts correlated in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NPB / TAP / NDR visibility fabric findings", "text"),
]

_DEMO_NPB = [
    {
        "visibility_fabric": "dc1-gigamon-corelight-ndr-fabric",
        "ndr_stack": "Gigamon GigaVUE-HC3 + Corelight Zeek + Suricata",
        "ns_ew_optical_tap_coverage": True,
        "tls_decrypt_or_ja4_metadata": True,
        "packet_drop_below_01pct": True,
        "npb_sensor_oob_isolated": True,
        "ndr_zeek_alerts_siem": True,
    },
    {
        "visibility_fabric": "dc2-oversubscribed-span-blind",
        "ndr_stack": "Oversubscribed Switch SPAN Only (18% Packet Loss)",
        "ns_ew_optical_tap_coverage": False,
        "tls_decrypt_or_ja4_metadata": False,
        "packet_drop_below_01pct": False,
        "npb_sensor_oob_isolated": False,
        "ndr_zeek_alerts_siem": False,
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


def audit_npb_tap_ndr_visibility(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NPB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ns_ew_optical_tap_coverage", False):
            risk += 25
            notes.append("Visibility blind spots on core east-west or perimeter trunks (SPAN-only)")
        if not item.get("tls_decrypt_or_ja4_metadata", False):
            risk += 20
            notes.append("NDR sensors blind to encrypted TLS 1.3 flows (no decrypt broker or JA4)")
        if not item.get("packet_drop_below_01pct", False):
            risk += 25
            notes.append("NDR sensor packet drops >=0.1% causing missed lateral-movement detections")
        if not item.get("npb_sensor_oob_isolated", False):
            risk += 15
            notes.append("NPB/NDR management plane exposed to production LAN (tap-tamper risk)")
        if not item.get("ndr_zeek_alerts_siem", False):
            risk += 15
            notes.append("NDR detections and Zeek telemetry not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "visibility_fabric": str(item.get("visibility_fabric", "unknown")),
            "ndr_stack": str(item.get("ndr_stack", "unknown")),
            "ns_ew_optical_tap_coverage": bool(item.get("ns_ew_optical_tap_coverage", False)),
            "tls_decrypt_or_ja4_metadata": bool(item.get("tls_decrypt_or_ja4_metadata", False)),
            "packet_drop_below_01pct": bool(item.get("packet_drop_below_01pct", False)),
            "npb_sensor_oob_isolated": bool(item.get("npb_sensor_oob_isolated", False)),
            "ndr_zeek_alerts_siem": bool(item.get("ndr_zeek_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_packet_broker_ndr_tap_visibility_auditor",
        "standards": ["NIST SP 800-53 SI-4", "CISA ZTMM 2.0 Visibility", "OMB M-21-31"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Packet Broker (NPB), Out-of-Band TAP & NDR Visibility Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Visibility Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Fabric | Stack | Optical TAP | TLS/JA4 | <0.1% Drop | OOB Mgmt | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['visibility_fabric']} | {r['ndr_stack']} | "
            f"{'Yes' if r['ns_ew_optical_tap_coverage'] else 'No'} | "
            f"{'Yes' if r['tls_decrypt_or_ja4_metadata'] else 'No'} | "
            f"{'Yes' if r['packet_drop_below_01pct'] else 'No'} | "
            f"{'Yes' if r['npb_sensor_oob_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/npb-tap-ndr-sensor-visibility-audit/audit")
async def api_audit_npb_ndr(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_npb_tap_ndr_visibility(body.get("items"))


@router.post("/network/npb-tap-ndr-sensor-visibility-audit.md", response_class=PlainTextResponse)
async def md_audit_npb_ndr(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_npb_tap_ndr_visibility(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
