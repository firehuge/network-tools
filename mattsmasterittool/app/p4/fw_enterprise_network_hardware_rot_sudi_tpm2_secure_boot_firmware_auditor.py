"""Enterprise Network Hardware Root-of-Trust, SUDI & TPM 2.0 Secure Boot Auditor.

Evaluates perimeter firewalls, core routers, and switches for hardware-backed
Root-of-Trust (Cisco Trust Anchor / SUDI, Palo Alto Secure Boot, FortiGate BIOS
Security Level 2, Juniper TPM 2.0 measured boot): cryptographic firmware image
verification, anti-rollback fuse/version enforcement, locked ROMMON/BIOS/JTAG
console bootloaders, and remote attestation telemetry into SOC SIEM.
Aligned with NIST SP 800-193 Platform Firmware Resiliency & NSA Network Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_HWROT = [
    ("appliance_fleet_domain", "Enterprise network appliance hardware root-of-trust fleet domain", "text"),
    ("vendor_hwrot_stack", "Hardware RoT Stack (Cisco SUDI/TAm, PAN-OS Secure Boot, FortiGate BIOS L2, Juniper TPM2)", "text"),
    ("hardware_secure_boot_verified", "Hardware-anchored Secure Boot & TPM 2.0 / SUDI measured boot active", "bool"),
    ("signed_firmware_anti_rollback", "Vendor-signed OS/BIOS images enforced with anti-rollback protection", "bool"),
    ("bootloader_rommon_jtag_locked", "BIOS/ROMMON/GRUB password-locked and physical JTAG/USB auto-boot disabled", "bool"),
    ("periodic_remote_attestation", "Automated periodic hardware PCR / SUDI remote attestation verifies fleet integrity", "bool"),
    ("firmware_tamper_siem_alerts", "Bootloader violations, unsigned image loads & PCR drift alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network hardware root-of-trust & secure boot findings", "text"),
]

_DEMO_HWROT = [
    {
        "appliance_fleet_domain": "prod-perimeter-fw-core-hwrot-fleet",
        "vendor_hwrot_stack": "PAN-OS Secure Boot + Cisco Trust Anchor SUDI + FortiGate BIOS L2 (TPM2 Attested)",
        "hardware_secure_boot_verified": True,
        "signed_firmware_anti_rollback": True,
        "bootloader_rommon_jtag_locked": True,
        "periodic_remote_attestation": True,
        "firmware_tamper_siem_alerts": True,
    },
    {
        "appliance_fleet_domain": "legacy-edge-routers-unlocked-rommon",
        "vendor_hwrot_stack": "Legacy Edge Fleet (No TPM2 / Unsigned Image Allowed / Unlocked ROMMON USB Boot)",
        "hardware_secure_boot_verified": False,
        "signed_firmware_anti_rollback": False,
        "bootloader_rommon_jtag_locked": False,
        "periodic_remote_attestation": False,
        "firmware_tamper_siem_alerts": False,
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


def audit_net_hwrot_secure_boot(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_HWROT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("hardware_secure_boot_verified", False):
            risk += 30
            notes.append("Disabled hardware Secure Boot or missing TPM 2.0 / SUDI allows persistent ROMMON/firmware implants")
        if not item.get("signed_firmware_anti_rollback", False):
            risk += 25
            notes.append("Missing firmware signature verification or anti-rollback enables downgrade to vulnerable OS builds")
        if not item.get("bootloader_rommon_jtag_locked", False):
            risk += 20
            notes.append("Unlocked BIOS/ROMMON or enabled USB auto-boot permits physical or console password bypass")
        if not item.get("periodic_remote_attestation", False):
            risk += 15
            notes.append("No periodic remote PCR/SUDI attestation leaves silent firmware tampering undetected across fleet")
        if not item.get("firmware_tamper_siem_alerts", False):
            risk += 10
            notes.append("Bootloader integrity violations and PCR drift events not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "appliance_fleet_domain": str(item.get("appliance_fleet_domain", "unknown")),
            "vendor_hwrot_stack": str(item.get("vendor_hwrot_stack", "unknown")),
            "hardware_secure_boot_verified": bool(item.get("hardware_secure_boot_verified", False)),
            "signed_firmware_anti_rollback": bool(item.get("signed_firmware_anti_rollback", False)),
            "bootloader_rommon_jtag_locked": bool(item.get("bootloader_rommon_jtag_locked", False)),
            "periodic_remote_attestation": bool(item.get("periodic_remote_attestation", False)),
            "firmware_tamper_siem_alerts": bool(item.get("firmware_tamper_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_hardware_rot_sudi_tpm2_secure_boot_firmware_auditor",
        "standards": ["NIST SP 800-193 Platform Firmware Resiliency", "NSA Network Infrastructure Hardening"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Hardware Root-of-Trust, SUDI & TPM 2.0 Secure Boot Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Appliance Fleets Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Fleet Domain | Hardware RoT Stack | Secure Boot | Signed FW | Bootloader Lock | Attestation | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['appliance_fleet_domain']} | {r['vendor_hwrot_stack']} | "
            f"{'Yes' if r['hardware_secure_boot_verified'] else 'No'} | "
            f"{'Yes' if r['signed_firmware_anti_rollback'] else 'No'} | "
            f"{'Yes' if r['bootloader_rommon_jtag_locked'] else 'No'} | "
            f"{'Yes' if r['periodic_remote_attestation'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-hwrot-sudi-tpm2-secureboot-sec/audit")
async def api_audit_net_hwrot(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_hwrot_secure_boot(body.get("items"))


@router.post("/network/net-hwrot-sudi-tpm2-secureboot-sec.md", response_class=PlainTextResponse)
async def md_audit_net_hwrot(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_hwrot_secure_boot(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
