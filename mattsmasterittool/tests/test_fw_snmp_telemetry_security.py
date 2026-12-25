"""Unit tests for SNMPv3 & gNMI/NETCONF Streaming Telemetry Security Auditor."""
import pytest
from app.p4 import fw_snmp_telemetry_security as SNMP


def test_snmp_telemetry_hardened_and_legacy():
    good = SNMP.audit_snmp_telemetry_security(
        "snmp-server view RO-VIEW iso included\n"
        "snmp-server group NMS-RO v3 priv read RO-VIEW\n"
        "snmp-server user nmsmon NMS-RO v3 auth sha256 priv aes256\n"
        "snmp-server source-interface traps Loopback0\n"
        "snmp-server host 203.0.113.50 vrf mgmt version 3 priv nmsmon\n"
        "snmp-server enable traps snmp authentication\n"
        "netconf-yang\n"
        "logging host 203.0.113.50 syslog siem\n"
    )
    assert good["vendor"] == "cisco_iosxe_nxos"
    assert good["telemetry_sec_score"] == 100
    assert good["telemetry_sec_grade"] == "A"
    assert good["stig_snmp_ready"] is True

    bad = SNMP.audit_snmp_telemetry_security(
        "snmp-server community public RW\n"
        "snmp-server user olduser v3 auth md5 priv des\n"
    )
    assert bad["stig_snmp_ready"] is False
    assert bad["telemetry_sec_score"] == 0
    assert bad["telemetry_sec_grade"] == "F"
    md = SNMP.render_snmp_telemetry_security_markdown(bad)
    assert "DISA STIG" in md
    assert "snmpv3_authpriv_no_legacy_v1_v2c" in md


def test_snmp_telemetry_empty_raises():
    with pytest.raises(ValueError):
        SNMP.audit_snmp_telemetry_security(" ")
