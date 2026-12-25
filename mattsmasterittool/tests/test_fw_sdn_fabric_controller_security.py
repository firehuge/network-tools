"""Unit tests for SDN Fabric Controller Security Auditor."""
import pytest
from app.p4 import fw_sdn_fabric_controller_security as SDN


def test_sdn_controller_hardened_and_weak():
    hardened = (
        "apic cluster-size 3 quorum\n"
        "southbound mtls tls 1.3\n"
        "enforced-vrf default-deny\n"
        "oob-mgmt saml mfa tacacs\n"
        "encrypted-backup immutable firmware-sign sha256\n"
        "syslog siem audit-log\n"
    )
    res = SDN.audit_sdn_fabric_controller(hardened)
    assert res["vendor"] == "cisco_aci_apic"
    assert res["sdn_security_score"] == 100
    assert res["sdn_security_grade"] == "A"
    assert res["stig_sdn_ready"] is True
    md = SDN.render_sdn_fabric_controller_markdown(res)
    assert "SDN Fabric Controller Security Audit" in md

    weak = "apic vzany permit-all\n openflow tcp cleartext\n"
    bad = SDN.audit_sdn_fabric_controller(weak)
    assert bad["sdn_security_score"] < 40
    assert bad["stig_sdn_ready"] is False


def test_sdn_controller_empty_raises():
    with pytest.raises(ValueError):
        SDN.audit_sdn_fabric_controller("")
