"""Unit tests for IoT, BMS & Medical-Device Profiling & NAC Security Auditor."""
import pytest
from app.p4 import fw_iot_nac_profiling as IOT


def test_iot_nac_profiling_hardened_and_flat_network():
    good = IOT.audit_iot_nac_profiling(
        "! Cisco ISE IoT profiling + PVLAN isolation\n"
        "device-sensor accounting\n"
        "profiling enable dhcp-probe lldp-probe\n"
        "vlan 400 name iot-vlan\n"
        "private-vlan isolated\n"
        "dacl-iot iot-egress-allowlist\n"
        "coa quarantine-vlan 999\n"
        "netflow iot-security\n"
        "syslog siem radius-accounting\n"
    )
    assert good["vendor"] == "cisco_ise"
    assert good["iot_nac_score"] == 100
    assert good["iot_nac_grade"] == "A"
    assert good["nist_800_213_ready"] is True

    bad = IOT.audit_iot_nac_profiling(
        "mab allow-corp\nfrom iot to corp action allow\nfrom iot to untrust destination any action allow\n"
    )
    assert bad["nist_800_213_ready"] is False
    assert bad["iot_nac_score"] == 0
    assert bad["iot_nac_grade"] == "F"
    md = IOT.render_iot_nac_profiling_markdown(bad)
    assert "NIST SP 800-213" in md
    assert "automated_iot_profiling_and_mab_guard" in md


def test_iot_nac_profiling_empty_raises():
    with pytest.raises(ValueError):
        IOT.audit_iot_nac_profiling(" ")
