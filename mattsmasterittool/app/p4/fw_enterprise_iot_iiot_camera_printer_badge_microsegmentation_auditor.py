"""Enterprise IoT / Physical Security (Cameras, Badges, Printers) Microsegmentation Auditor.

Evaluates IoT & physical-security VLANs for zero-east-west isolated IoT VRFs,
allowlist-only egress to dedicated NVR/badge-controller/print-server IPs (zero
direct internet access), automated IoT fingerprinting & default-cred elimination,
disabled UPnP/Telnet/SNMPv1-2c, and SIEM IoT-lateral-probe alerting.
Aligned with NIST SP 800-213 IoT Cybersecurity & CISA Physical-Cyber Convergence.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IOT_MICROSEG = [
    ("iot_enclave_name", "Enterprise IoT / physical-security VLAN (Cameras, Badge Readers, Printers, HVAC)", "text"),
    ("iot_control_stack", "IoT Security Stack (PAN-OS IoT Security + Isolated VRF + Armis/Claroty)", "text"),
    ("zero_east_west_iot_vrf", "IoT/camera/printer VLANs isolated in zero-east-west VRF with zero path to AD/user LAN", "bool"),
    ("allowlist_only_no_direct_inet", "IoT egress strictly allowlisted to NVR/badge/print controllers (zero direct internet)", "bool"),
    ("default_creds_eliminated_profiled", "Automated IoT fingerprinting active and 100% of default vendor passwords rotated", "bool"),
    ("upnp_telnet_snmpv12_disabled", "UPnP, Telnet, HTTP admin and SNMPv1/v2c disabled across all managed IoT endpoints", "bool"),
    ("iot_lateral_probe_egress_siem", "IoT lateral port-scans and anomalous outbound C2/DNS beacons alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IoT / physical-security microsegmentation findings", "text"),
]

_DEMO_IOT = [
    {
        "iot_enclave_name": "hq-physsec-cameras-badges-vrf-iso",
        "iot_control_stack": "PAN-OS IoT Security + Isolated VRF (Allowlist NVR/Badge Only + Zero Internet)",
        "zero_east_west_iot_vrf": True,
        "allowlist_only_no_direct_inet": True,
        "default_creds_eliminated_profiled": True,
        "upnp_telnet_snmpv12_disabled": True,
        "iot_lateral_probe_egress_siem": True,
    },
    {
        "iot_enclave_name": "branch-flat-corp-printers-cameras",
        "iot_control_stack": "Shared Corp LAN Printers/Cameras (Direct Internet / Default Creds / Open Telnet)",
        "zero_east_west_iot_vrf": False,
        "allowlist_only_no_direct_inet": False,
        "default_creds_eliminated_profiled": False,
        "upnp_telnet_snmpv12_disabled": False,
        "iot_lateral_probe_egress_siem": False,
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


def audit_iot_camera_badge_printer_microseg(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IOT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_east_west_iot_vrf", False):
            risk += 30
            notes.append("Cameras/printers on corp LAN allow compromised IoT firmware to pivot straight to AD")
        if not item.get("allowlist_only_no_direct_inet", False):
            risk += 25
            notes.append("Direct internet access on IoT/camera VLANs enables Mirai botnet recruitment & cloud exfil")
        if not item.get("default_creds_eliminated_profiled", False):
            risk += 20
            notes.append("Unprofiled IoT devices with factory-default credentials allow instant takeover")
        if not item.get("upnp_telnet_snmpv12_disabled", False):
            risk += 15
            notes.append("Open Telnet/UPnP/SNMPv1-2c on printers and badges exposes unauthenticated admin control")
        if not item.get("iot_lateral_probe_egress_siem", False):
            risk += 10
            notes.append("IoT lateral scan attempts and anomalous egress not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "iot_enclave_name": str(item.get("iot_enclave_name", "unknown")),
            "iot_control_stack": str(item.get("iot_control_stack", "unknown")),
            "zero_east_west_iot_vrf": bool(item.get("zero_east_west_iot_vrf", False)),
            "allowlist_only_no_direct_inet": bool(item.get("allowlist_only_no_direct_inet", False)),
            "default_creds_eliminated_profiled": bool(item.get("default_creds_eliminated_profiled", False)),
            "upnp_telnet_snmpv12_disabled": bool(item.get("upnp_telnet_snmpv12_disabled", False)),
            "iot_lateral_probe_egress_siem": bool(item.get("iot_lateral_probe_egress_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_iot_iiot_camera_printer_badge_microsegmentation_auditor",
        "standards": ["NIST SP 800-213 IoT Security", "CISA Physical-Cyber Convergence"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IoT / Physical Security (Cameras, Badges, Printers) Microsegmentation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IoT Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| IoT Enclave | Stack | Isolated VRF | No Direct Inet | No Def Creds | No Telnet/UPnP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['iot_enclave_name']} | {r['iot_control_stack']} | "
            f"{'Yes' if r['zero_east_west_iot_vrf'] else 'No'} | "
            f"{'Yes' if r['allowlist_only_no_direct_inet'] else 'No'} | "
            f"{'Yes' if r['default_creds_eliminated_profiled'] else 'No'} | "
            f"{'Yes' if r['upnp_telnet_snmpv12_disabled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/iot-camera-badge-printer-microseg/audit")
async def api_audit_iot_microseg(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_iot_camera_badge_printer_microseg(body.get("items"))


@router.post("/network/iot-camera-badge-printer-microseg.md", response_class=PlainTextResponse)
async def md_audit_iot_microseg(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_iot_camera_badge_printer_microseg(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
