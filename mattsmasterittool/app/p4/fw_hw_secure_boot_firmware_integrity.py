"""Network Hardware Supply-Chain, TPM/Secure-Boot & Firmware Integrity Auditor.

Audits multi-vendor network hardware root-of-trust and firmware verification configs
(Cisco TAM/SUDI/Secure-Boot, Juniper Verified Exec/TPM, Arista Signed SWI/TPM,
Palo Alto PAN-OS FIPS-CC Self-Test, FortiGate BIOS Security Level) against
NIST SP 800-193 (Platform Firmware Resiliency), EO 14028, and NIST SI-7 / SR-11.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_HW_SECURE_BOOT = (
    ("score", "0-100 Hardware Secure-Boot & Firmware Integrity posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("firmware_resilient", "Whether hardware meets NIST SP 800-193 & SI-7 firmware baseline", "bool"),
    ("vendor_detected", "Detected network hardware / OS vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_tam", re.compile(r"\b(trust-anchor|sudi|rommon|cisco\s+secure-boot|software\s+authenticity)\b", re.I)),
    ("juniper_veriexec", re.compile(r"\b(veriexec|verified-exec|junos.*tpm|secure-boot-key)\b", re.I)),
    ("fortinet_bios", re.compile(r"\b(bios-security-level|fortios.*signature|cfg-save|fips-cc)\b", re.I)),
    ("paloalto_fips", re.compile(r"\b(fips-cc|pan-os.*self-test|signed-content|tamper-evident)\b", re.I)),
    ("arista_tpm", re.compile(r"\b(signed-swi|arista.*tpm|boot\s+verify)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def audit_hw_secure_boot_firmware(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit network appliance Secure Boot, TPM root-of-trust, and signed firmware integrity."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Secure Boot or firmware image signature verification disabled
    if re.search(r"\b(no\s+secure-boot|secure-boot\s+disable|allow-unsigned-image|bios-security-level\s+low|skip-image-verify|veriexec\s+disable)\b", text, re.I):
        _add(
            "HWFW-001",
            "critical",
            "Hardware Secure Boot or firmware digital-signature verification is disabled",
            "NIST SP 800-193 / SI-7",
            "Enable hardware Secure Boot, high BIOS security level, and mandatory cryptographic image signature verification.",
        )

    # 2. Missing hardware root-of-trust (TPM / TAM / SUDI / Verified Exec)
    has_rot = bool(re.search(r"\b(tpm|trust-anchor|sudi|veriexec|verified-exec|secure-boot\s+enable|bios-security-level\s+high|fips-cc)\b", text, re.I))
    if not has_rot:
        _add(
            "HWFW-002",
            "critical",
            "No hardware root-of-trust (TPM 2.0, Cisco TAM/SUDI, Veriexec, or FIPS-CC Secure Boot) detected",
            "NIST SP 800-193 / SR-11",
            "Enable TPM/TAM hardware root-of-trust and verify factory SUDI/IDevID attestation on every boot.",
        )

    # 3. Missing signed OS / ROMMON / BIOS image integrity verification
    has_sig = bool(re.search(r"\b(software\s+authenticity|signed-swi|image-verify|sha256|sha512|firmware-signature|signed-content)\b", text, re.I))
    if not has_sig:
        _add(
            "HWFW-003",
            "high",
            "OS image and bootloader updates lack enforced cryptographic signature or SHA-256 verification",
            "NIST SI-7 / CM-3",
            "Require vendor-signed firmware packages and verify SHA-256/SHA-512 digests prior to staging or reboot.",
        )

    # 4. Unprotected ROMMON / BIOS / USB boot recovery menu
    has_bios_lock = bool(re.search(r"\b(bios-password|rommon-lock|usb-boot\s+disable|no\s+service\s+password-recovery|boot-password|console-lock)\b", text, re.I))
    if not has_bios_lock:
        _add(
            "HWFW-004",
            "high",
            "Bootloader/BIOS menu or USB boot lacks password lock and physical-recovery restrictions",
            "NIST PE-3 / CM-7",
            "Set a strong BIOS/ROMMON password, disable USB/TFTP boot, and restrict unauthorized password recovery.",
        )

    # 5. Missing anti-rollback / firmware downgrade protection
    has_rollback = bool(re.search(r"\b(anti-rollback|minimum-version|no-downgrade|rollback-protect|golden-image)\b", text, re.I))
    if not has_rollback:
        _add(
            "HWFW-005",
            "medium",
            "No anti-rollback or golden-image firmware recovery guardrail configured",
            "NIST SP 800-193 / CP-10",
            "Enable hardware anti-rollback counters and maintain a signed golden recovery image.",
        )

    # 6. Missing boot-attestation / firmware-integrity syslog reporting
    has_log = bool(re.search(r"\b(attestation-log|boot-log|syslog|siem|audit-log|integrity-report)\b", text, re.I))
    if not has_log:
        _add(
            "HWFW-006",
            "low",
            "Boot-time firmware attestation and self-test results are not forwarded to SIEM",
            "NIST AU-2 / SI-7",
            "Forward Secure Boot, TPM attestation, and FIPS self-test telemetry to centralized SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "firmware_resilient": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_hw_secure_boot_markdown(result: dict[str, Any]) -> str:
    """Render Hardware Secure-Boot & Firmware Integrity audit as Markdown."""
    lines = [
        "# Network Hardware Secure-Boot, TPM & Firmware Integrity Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **Firmware Resilient (SP 800-193):** {'YES' if result['firmware_resilient'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No hardware/firmware integrity findings detected. Meets NIST SP 800-193 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/hw-secure-boot-firmware/audit")
async def api_hw_secure_boot_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_hw_secure_boot_firmware(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/hw-secure-boot-firmware/audit.md")
async def ui_hw_secure_boot_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_hw_secure_boot_firmware(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Hardware Secure-Boot & Firmware Integrity Audit ({res['score']}/100)")
    return Response(
        render_hw_secure_boot_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-hw-secure-boot-firmware-audit.md"'},
    )
