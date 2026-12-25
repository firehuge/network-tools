"""Enterprise NDR, Optical TAP Coverage & JA4/TLS-Fingerprint C2 Visibility Auditor.

Evaluates NDR deployments (Corelight/Zeek, ExtraHop, Vectra, Darktrace) for
optical TAP / packet-broker full-duplex east-west & north-south visibility,
JA3/JA4/JA4+ encrypted-TLS C2 fingerprinting, DNS-tunneling/beacon detection,
SOAR firewall DAG auto-block integration, and SIEM high-fidelity alerting.
Aligned with NIST SP 800-53 SI-4, CISA Zero Trust Visibility & MITRE ATT&CK.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NDR_JA4 = [
    ("ndr_sensor_zone", "Enterprise NDR sensor zone (Core DC East-West, Internet Edge, Cloud VPC Mirror)", "text"),
    ("ndr_platform_stack", "NDR Stack (Corelight Zeek, ExtraHop RevealX, Vectra AI + Gigamon TAP Broker)", "text"),
    ("optical_tap_full_ew_coverage", "Optical TAPs / VPC traffic-mirroring capture 100% of core east-west & edge links", "bool"),
    ("ja4_encrypted_tls_fingerprinting", "JA3/JA4/JA4+ TLS & HTTP/2 fingerprinting flags malware C2 without breaking pinned certs", "bool"),
    ("dns_tunnel_beacon_detection_on", "Automated periodic C2-beaconing, DNS-tunneling and Cobalt-Strike detections active", "bool"),
    ("soar_fw_dag_autoblock_wired", "Confirmed high-confidence NDR C2 detections auto-push Dynamic Address Group blocks to FWs", "bool"),
    ("ndr_high_fidelity_alerts_siem", "NDR encrypted-C2, lateral-movement and exfil detections correlated in SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NDR TAP visibility & JA4 encrypted-C2 detection findings", "text"),
]

_DEMO_NDR = [
    {
        "ndr_sensor_zone": "dc-core-corelight-zeek-gigamon-ja4",
        "ndr_platform_stack": "Corelight Zeek + Gigamon Optical TAPs (JA4+ C2 Fingerprinting + SOAR FW DAG)",
        "optical_tap_full_ew_coverage": True,
        "ja4_encrypted_tls_fingerprinting": True,
        "dns_tunnel_beacon_detection_on": True,
        "soar_fw_dag_autoblock_wired": True,
        "ndr_high_fidelity_alerts_siem": True,
    },
    {
        "ndr_sensor_zone": "legacy-perimeter-only-oversubscribed-span",
        "ndr_platform_stack": "Oversubscribed Edge SPAN (Zero East-West TAP / No JA4 / No Beacon Detection)",
        "optical_tap_full_ew_coverage": False,
        "ja4_encrypted_tls_fingerprinting": False,
        "dns_tunnel_beacon_detection_on": False,
        "soar_fw_dag_autoblock_wired": False,
        "ndr_high_fidelity_alerts_siem": False,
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


def audit_ndr_tap_ja4_encrypted_c2(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NDR
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("optical_tap_full_ew_coverage", False):
            risk += 30
            notes.append("Oversubscribed SPAN or missing east-west TAPs leave lateral movement invisible to SOC")
        if not item.get("ja4_encrypted_tls_fingerprinting", False):
            risk += 25
            notes.append("Missing JA3/JA4 TLS fingerprinting blinds NDR to encrypted C2 on pinned TLS 1.3 channels")
        if not item.get("dns_tunnel_beacon_detection_on", False):
            risk += 20
            notes.append("No automated DNS-tunneling or beacon-jitter analysis misses stealthy low-and-slow C2")
        if not item.get("soar_fw_dag_autoblock_wired", False):
            risk += 15
            notes.append("Manual-only NDR response slows containment of active C2 and ransomware beaconing")
        if not item.get("ndr_high_fidelity_alerts_siem", False):
            risk += 10
            notes.append("NDR detections not correlated with endpoint/identity telemetry in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ndr_sensor_zone": str(item.get("ndr_sensor_zone", "unknown")),
            "ndr_platform_stack": str(item.get("ndr_platform_stack", "unknown")),
            "optical_tap_full_ew_coverage": bool(item.get("optical_tap_full_ew_coverage", False)),
            "ja4_encrypted_tls_fingerprinting": bool(item.get("ja4_encrypted_tls_fingerprinting", False)),
            "dns_tunnel_beacon_detection_on": bool(item.get("dns_tunnel_beacon_detection_on", False)),
            "soar_fw_dag_autoblock_wired": bool(item.get("soar_fw_dag_autoblock_wired", False)),
            "ndr_high_fidelity_alerts_siem": bool(item.get("ndr_high_fidelity_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ndr_east_west_encrypted_traffic_ja4_tls_fingerprint_auditor",
        "standards": ["NIST SP 800-53 SI-4", "CISA Zero Trust Visibility", "MITRE ATT&CK"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NDR, Optical TAP Coverage & JA4/TLS-Fingerprint C2 Visibility Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NDR Sensor Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| NDR Zone | Stack | Optical TAP | JA4+ TLS | Beacon/DNS | SOAR Block | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ndr_sensor_zone']} | {r['ndr_platform_stack']} | "
            f"{'Yes' if r['optical_tap_full_ew_coverage'] else 'No'} | "
            f"{'Yes' if r['ja4_encrypted_tls_fingerprinting'] else 'No'} | "
            f"{'Yes' if r['dns_tunnel_beacon_detection_on'] else 'No'} | "
            f"{'Yes' if r['soar_fw_dag_autoblock_wired'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ndr-tap-ja4-encrypted-c2-visibility/audit")
async def api_audit_ndr_ja4(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ndr_tap_ja4_encrypted_c2(body.get("items"))


@router.post("/network/ndr-tap-ja4-encrypted-c2-visibility.md", response_class=PlainTextResponse)
async def md_audit_ndr_ja4(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ndr_tap_ja4_encrypted_c2(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
