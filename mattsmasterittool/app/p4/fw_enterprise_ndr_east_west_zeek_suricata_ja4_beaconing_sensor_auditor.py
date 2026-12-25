"""Enterprise NDR (Corelight Zeek / Suricata / ExtraHop / Vectra) East-West Auditor.

Evaluates enterprise Network Detection & Response (NDR) sensor grids for 100%
north-south + east-west core TAP/SPAN visibility, JA4+ TLS fingerprinting & C2
beaconing analytics, automated firewall/EDR SOAR containment, <0.5% sensor
packet-drop SLA with 30-day metadata + rolling PCAP retention, and SIEM alert
correlation. Aligned with NIST SP 800-94 IDPS & CISA Zero Trust Visibility.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NDR_GRID = [
    ("ndr_sensor_zone", "Enterprise NDR north-south & east-west sensor visibility zone", "text"),
    ("ndr_platform_stack", "NDR Stack (Corelight Zeek + Suricata, ExtraHop Reveal(x), Vectra, Darktrace)", "text"),
    ("east_west_core_tap_coverage", "100% of perimeter + east-west core/DC VLANs mirrored via passive TAP/NPB to NDR", "bool"),
    ("ja4_tls_beaconing_analytics", "JA4/JA4+ TLS fingerprinting, C2 periodic-beaconing & SMB/Kerberos lateral analytics on", "bool"),
    ("soar_fw_edr_auto_containment", "High-confidence NDR C2/exfil detections trigger automated firewall block / EDR isolate", "bool"),
    ("low_drop_30d_meta_pcap_sla", "Sensor packet-drop rate <0.5% under peak load with 30d Zeek metadata + rolling PCAP", "bool"),
    ("ndr_incident_siem_correlated", "NDR detections, lateral-movement chains & sensor-health drops correlated in SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NDR east-west sensor & JA4 beaconing detection findings", "text"),
]

_DEMO_NDR = [
    {
        "ndr_sensor_zone": "prod-dc-corelight-zeek-suricata-ja4",
        "ndr_platform_stack": "Corelight Zeek + Suricata (100% Core TAP + JA4+ Beacon ML + SOAR FW Block + <0.1% Drop)",
        "east_west_core_tap_coverage": True,
        "ja4_tls_beaconing_analytics": True,
        "soar_fw_edr_auto_containment": True,
        "low_drop_30d_meta_pcap_sla": True,
        "ndr_incident_siem_correlated": True,
    },
    {
        "ndr_sensor_zone": "legacy-perimeter-only-oversubscribed-span",
        "ndr_platform_stack": "Perimeter-Only Oversubscribed SPAN (No East-West / 14% Packet Drops / Alert Only)",
        "east_west_core_tap_coverage": False,
        "ja4_tls_beaconing_analytics": False,
        "soar_fw_edr_auto_containment": False,
        "low_drop_30d_meta_pcap_sla": False,
        "ndr_incident_siem_correlated": False,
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


def audit_ndr_zeek_suricata_ja4_beaconing(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NDR
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("east_west_core_tap_coverage", False):
            risk += 30
            notes.append("Perimeter-only NDR leaves internal ransomware SMB/WinRM lateral movement completely invisible")
        if not item.get("ja4_tls_beaconing_analytics", False):
            risk += 25
            notes.append("Missing JA4+ TLS fingerprinting & beaconing detection lets encrypted C2 blend into normal HTTPS")
        if not item.get("low_drop_30d_meta_pcap_sla", False):
            risk += 20
            notes.append("Oversubscribed SPAN packet drops (>0.5%) break stream reassembly and cripple incident forensics")
        if not item.get("soar_fw_edr_auto_containment", False):
            risk += 15
            notes.append("Manual-only NDR response lets active C2/exfiltration run for hours outside business shifts")
        if not item.get("ndr_incident_siem_correlated", False):
            risk += 10
            notes.append("NDR lateral-movement detections and sensor-drop alerts not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ndr_sensor_zone": str(item.get("ndr_sensor_zone", "unknown")),
            "ndr_platform_stack": str(item.get("ndr_platform_stack", "unknown")),
            "east_west_core_tap_coverage": bool(item.get("east_west_core_tap_coverage", False)),
            "ja4_tls_beaconing_analytics": bool(item.get("ja4_tls_beaconing_analytics", False)),
            "soar_fw_edr_auto_containment": bool(item.get("soar_fw_edr_auto_containment", False)),
            "low_drop_30d_meta_pcap_sla": bool(item.get("low_drop_30d_meta_pcap_sla", False)),
            "ndr_incident_siem_correlated": bool(item.get("ndr_incident_siem_correlated", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ndr_east_west_zeek_suricata_ja4_beaconing_sensor_auditor",
        "standards": ["NIST SP 800-94 IDPS", "CISA Zero Trust Visibility"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NDR (Corelight Zeek / Suricata / JA4+) East-West Sensor Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NDR Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| NDR Zone | Stack | E-W TAP | JA4+ ML | SOAR Block | <0.5% Drop | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ndr_sensor_zone']} | {r['ndr_platform_stack']} | "
            f"{'Yes' if r['east_west_core_tap_coverage'] else 'No'} | "
            f"{'Yes' if r['ja4_tls_beaconing_analytics'] else 'No'} | "
            f"{'Yes' if r['soar_fw_edr_auto_containment'] else 'No'} | "
            f"{'Yes' if r['low_drop_30d_meta_pcap_sla'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ndr-zeek-suricata-ja4-beaconing-sec/audit")
async def api_audit_ndr_grid(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ndr_zeek_suricata_ja4_beaconing(body.get("items"))


@router.post("/network/ndr-zeek-suricata-ja4-beaconing-sec.md", response_class=PlainTextResponse)
async def md_audit_ndr_grid(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ndr_zeek_suricata_ja4_beaconing(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
