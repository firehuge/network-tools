"""Enterprise Firewall & Network OS Firmware PSIRT / KEV SLA & Secure-Boot Auditor.

Evaluates multi-vendor firewall/router/switch fleets (PAN-OS, FortiOS, Cisco
IOS-XE/FTD, Juniper Junos, F5 TMOS) for zero End-of-Life firmware on perimeter
devices, <=72h emergency patching for CISA KEV / CVSS >=9.0 edge RCE bugs,
hardware Secure Boot / TPM image-signature attestation, nightly encrypted
off-box config backups, and SIEM firmware-tamper alerting.
Aligned with CISA BOD 22-01 (KEV), CISA Edge Device Guidance & NIST SI-2/SI-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FW_FIRMWARE = [
    ("device_fleet_group", "Enterprise firewall, router or core switch firmware fleet cohort", "text"),
    ("vendor_os_family", "Vendor OS (PAN-OS 11.1, FortiOS 7.4, IOS-XE 17.18, Junos, F5 TMOS)", "text"),
    ("zero_eol_eos_perimeter_gear", "Zero End-of-Life / End-of-Security-Support firmware running on perimeter gear", "bool"),
    ("kev_cvss9_patched_within_72h", "CISA KEV and CVSS >=9.0 edge-appliance PSIRT advisories patched within 72 hours", "bool"),
    ("secure_boot_signed_image_verified", "Hardware Secure Boot / TPM verifies cryptographic OS image signatures on boot", "bool"),
    ("nightly_encrypted_config_backups", "Automated nightly encrypted off-box config backups with quarterly restore drills", "bool"),
    ("firmware_tamper_kev_alerts_siem", "Boot-integrity warnings, unsigned image loads & PSIRT KEV hits alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network OS firmware PSIRT, KEV SLA & Secure-Boot findings", "text"),
]

_DEMO_FIRMWARE = [
    {
        "device_fleet_group": "prod-perimeter-panos-fortios-fleet",
        "vendor_os_family": "PAN-OS 11.1 + FortiOS 7.4 (Zero EOL + <=72h KEV Patch + Secure Boot + Backups)",
        "zero_eol_eos_perimeter_gear": True,
        "kev_cvss9_patched_within_72h": True,
        "secure_boot_signed_image_verified": True,
        "nightly_encrypted_config_backups": True,
        "firmware_tamper_kev_alerts_siem": True,
    },
    {
        "device_fleet_group": "legacy-eol-vpn-edge-unpatched-kev",
        "vendor_os_family": "EOL Edge Appliance (2 Open CISA KEV CVEs / No Secure Boot / No Off-Box Backup)",
        "zero_eol_eos_perimeter_gear": False,
        "kev_cvss9_patched_within_72h": False,
        "secure_boot_signed_image_verified": False,
        "nightly_encrypted_config_backups": False,
        "firmware_tamper_kev_alerts_siem": False,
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


def audit_net_device_firmware_psirt(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FIRMWARE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("kev_cvss9_patched_within_72h", False):
            risk += 35
            notes.append("Unpatched CISA KEV / CVSS >=9.0 edge appliance vulnerability invites immediate APT exploitation")
        if not item.get("zero_eol_eos_perimeter_gear", False):
            risk += 25
            notes.append("End-of-Life perimeter network appliance no longer receives vendor security patches")
        if not item.get("secure_boot_signed_image_verified", False):
            risk += 15
            notes.append("Missing hardware Secure Boot / signed-image verification leaves edge gear open to persistent implants")
        if not item.get("nightly_encrypted_config_backups", False):
            risk += 15
            notes.append("Lack of automated encrypted off-box config backups delays ransomware/hardware recovery")
        if not item.get("firmware_tamper_kev_alerts_siem", False):
            risk += 10
            notes.append("Firmware integrity and PSIRT KEV exposure alerts not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "device_fleet_group": str(item.get("device_fleet_group", "unknown")),
            "vendor_os_family": str(item.get("vendor_os_family", "unknown")),
            "zero_eol_eos_perimeter_gear": bool(item.get("zero_eol_eos_perimeter_gear", False)),
            "kev_cvss9_patched_within_72h": bool(item.get("kev_cvss9_patched_within_72h", False)),
            "secure_boot_signed_image_verified": bool(item.get("secure_boot_signed_image_verified", False)),
            "nightly_encrypted_config_backups": bool(item.get("nightly_encrypted_config_backups", False)),
            "firmware_tamper_kev_alerts_siem": bool(item.get("firmware_tamper_kev_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_device_firmware_sbom_psirt_cve_lifecycle_auditor",
        "standards": ["CISA BOD 22-01 (KEV)", "NIST SP 800-53 SI-2/SI-7", "CISA Edge Device Security"],
        "total_fleets": len(results),
        "critical_fleets": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall & Network OS Firmware PSIRT / KEV SLA & Secure-Boot Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Device Fleets Audited:** {report['total_fleets']} ({report['critical_fleets']} critical)",
        "",
        "| Device Fleet | Vendor OS | Zero EOL | KEV <=72h | Secure Boot | Backups | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['device_fleet_group']} | {r['vendor_os_family']} | "
            f"{'Yes' if r['zero_eol_eos_perimeter_gear'] else 'No'} | "
            f"{'Yes' if r['kev_cvss9_patched_within_72h'] else 'No'} | "
            f"{'Yes' if r['secure_boot_signed_image_verified'] else 'No'} | "
            f"{'Yes' if r['nightly_encrypted_config_backups'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-device-firmware-psirt-secureboot/audit")
async def api_audit_firmware_psirt(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_device_firmware_psirt(body.get("items"))


@router.post("/network/net-device-firmware-psirt-secureboot.md", response_class=PlainTextResponse)
async def md_audit_firmware_psirt(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_device_firmware_psirt(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
