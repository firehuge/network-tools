"""Enterprise Network Packet Broker (NPB), Optical TAP & NDR Visibility Auditor.

Evaluates visibility fabrics (Gigamon, Keysight/Ixia, Arista DANZ, Garland TAP)
for fail-safe passive optical TAP deployment (no oversubscribed SPAN drops),
TLS 1.3 decrypt-broker feeding IDS/NDR/DLP, deduplication with zero sensor
drops, east-west spine coverage, and SIEM TAP-down/drop alerting.
Aligned with NIST SP 800-53 SI-4 and MITRE D3FEND Network Traffic Analysis.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NPB_TAP = [
    ("visibility_fabric", "Data-center or perimeter packet-broker visibility fabric name", "text"),
    ("npb_platform", "NPB / TAP Stack (Gigamon GigaVUE, Keysight Vision, Arista DANZ, Garland)", "text"),
    ("passive_failsafe_taps_used", "Critical links tapped via passive/fail-safe optical TAPs (not oversubscribed SPAN)", "bool"),
    ("tls13_decrypt_broker_active", "Inline/OOB TLS decryption broker feeds unencrypted inspection stream to IDS/NDR", "bool"),
    ("dedup_zero_sensor_drops", "Packet deduplication enabled and NDR/IDS sensor drop rate stays under 0.1%", "bool"),
    ("east_west_spine_visible", "Both north-south internet edges and east-west DC spine trunks are tapped", "bool"),
    ("tap_drop_alerts_siem", "TAP link loss, bypass-relay flips and sensor packet-drop spikes alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified packet-broker, optical TAP & NDR visibility findings", "text"),
]

_DEMO_NPB = [
    {
        "visibility_fabric": "dc-core-gigamon-tap-fabric-01",
        "npb_platform": "Gigamon GigaVUE-HC3 + Passive Optical TAPs + TLS Decrypt -> Zeek/Suricata",
        "passive_failsafe_taps_used": True,
        "tls13_decrypt_broker_active": True,
        "dedup_zero_sensor_drops": True,
        "east_west_spine_visible": True,
        "tap_drop_alerts_siem": True,
    },
    {
        "visibility_fabric": "oversubscribed-span-blind-core",
        "npb_platform": "Oversubscribed Switch SPAN (14% Packet Drops / No East-West TAP)",
        "passive_failsafe_taps_used": False,
        "tls13_decrypt_broker_active": False,
        "dedup_zero_sensor_drops": False,
        "east_west_spine_visible": False,
        "tap_drop_alerts_siem": False,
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
        if not item.get("passive_failsafe_taps_used", False):
            risk += 25
            notes.append("Oversubscribed SPAN ports drop attack packets and lack fail-safe optical TAPs")
        if not item.get("east_west_spine_visible", False):
            risk += 25
            notes.append("East-west data-center spine links untapped (NDR blind to lateral movement)")
        if not item.get("tls13_decrypt_broker_active", False):
            risk += 20
            notes.append("Encrypted TLS traffic invisible to downstream IDS/NDR/DLP sensors")
        if not item.get("dedup_zero_sensor_drops", False):
            risk += 20
            notes.append("Duplicate packets or sensor drops degrade IDS/NDR detection fidelity")
        if not item.get("tap_drop_alerts_siem", False):
            risk += 10
            notes.append("TAP outages and sensor packet-drop spikes not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "visibility_fabric": str(item.get("visibility_fabric", "unknown")),
            "npb_platform": str(item.get("npb_platform", "unknown")),
            "passive_failsafe_taps_used": bool(item.get("passive_failsafe_taps_used", False)),
            "tls13_decrypt_broker_active": bool(item.get("tls13_decrypt_broker_active", False)),
            "dedup_zero_sensor_drops": bool(item.get("dedup_zero_sensor_drops", False)),
            "east_west_spine_visible": bool(item.get("east_west_spine_visible", False)),
            "tap_drop_alerts_siem": bool(item.get("tap_drop_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_packet_broker_tap_ndr_visibility_coverage_auditor",
        "standards": ["NIST SP 800-53 SI-4", "MITRE D3FEND Network Traffic Analysis"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Packet Broker (NPB), Optical TAP & NDR Visibility Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Visibility Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Visibility Fabric | NPB Stack | Passive TAP | TLS Decrypt | Zero Drops | E-W Spine | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['visibility_fabric']} | {r['npb_platform']} | "
            f"{'Yes' if r['passive_failsafe_taps_used'] else 'No'} | "
            f"{'Yes' if r['tls13_decrypt_broker_active'] else 'No'} | "
            f"{'Yes' if r['dedup_zero_sensor_drops'] else 'No'} | "
            f"{'Yes' if r['east_west_spine_visible'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/npb-tap-ndr-visibility-fabric/audit")
async def api_audit_npb_tap(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_npb_tap_ndr_visibility(body.get("items"))


@router.post("/network/npb-tap-ndr-visibility-fabric.md", response_class=PlainTextResponse)
async def md_audit_npb_tap(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_npb_tap_ndr_visibility(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
