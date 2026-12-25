"""Unit tests for Data Center Storage Network (SAN, iSCSI, FC & NVMe-oF) Auditor."""
import pytest
from app.p4 import fw_san_storage_network as SAN


def test_san_storage_network_hardened_and_open_zone():
    good = SAN.audit_san_storage_network(
        "! Cisco MDS Fibre Channel Fabric\n"
        "vsan database\n vsan 100 name PROD-SAN\n"
        "zone default-zone deny vsan 100\n"
        "single-initiator pwwn 20:00:00:25:b5:00:00:01\n"
        "fc-sp dh-chap aes-256-gcm\n"
        "ssh version 2\ntacacs rbac\n"
        "replication-vrf immutable-snapshot\n"
        "logging server 203.0.113.50 syslog siem\n"
    )
    assert good["vendor"] == "cisco_mds"
    assert good["san_security_score"] == 100
    assert good["san_security_grade"] == "A"
    assert good["nist_800_209_ready"] is True

    bad = SAN.audit_san_storage_network(
        "from corp to iscsi action allow\ndefault-zone permit\ntelnet enable\n"
    )
    assert bad["nist_800_209_ready"] is False
    assert bad["san_security_score"] == 0
    assert bad["san_security_grade"] == "F"
    md = SAN.render_san_storage_network_markdown(bad)
    assert "NIST SP 800-209" in md
    assert "fc_default_zone_deny_or_iscsi_mutual_chap" in md


def test_san_storage_network_empty_raises():
    with pytest.raises(ValueError):
        SAN.audit_san_storage_network(" ")
