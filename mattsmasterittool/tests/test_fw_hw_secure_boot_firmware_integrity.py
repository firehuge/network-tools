"""Unit tests for Hardware Secure-Boot, TPM & Firmware Integrity Auditor."""
from __future__ import annotations

from app.p4.fw_hw_secure_boot_firmware_integrity import (
    audit_hw_secure_boot_firmware,
    render_hw_secure_boot_markdown,
)


def test_hw_secure_boot_firmware_hardened_and_weak():
    hardened = """
    cisco secure-boot enable
    trust-anchor sudi tpm
    software authenticity sha256 image-verify
    rommon-lock no service password-recovery usb-boot disable
    anti-rollback golden-image
    syslog attestation-log siem
    """
    res_good = audit_hw_secure_boot_firmware(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["firmware_resilient"] is True
    assert res_good["vendor_detected"] == "cisco_tam"
    assert res_good["findings_count"] == 0

    weak = """
    no secure-boot
    allow-unsigned-image
    bios-security-level low
    """
    res_bad = audit_hw_secure_boot_firmware(weak)
    assert res_bad["score"] < 40
    assert res_bad["firmware_resilient"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"HWFW-001", "HWFW-002", "HWFW-003", "HWFW-004"} <= ids

    md = render_hw_secure_boot_markdown(res_bad)
    assert "Network Hardware Secure-Boot" in md
    assert "HWFW-001" in md
