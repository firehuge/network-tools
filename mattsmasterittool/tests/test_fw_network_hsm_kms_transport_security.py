"""Unit tests for Network-Attached HSM & KMS Transport Security Auditor."""
import pytest
from app.p4 import fw_network_hsm_kms_transport_security as HSM


def test_hsm_kms_transport_hardened_and_weak():
    hardened = (
        "thales luna ntls tls 1.3 client-cert-verify\n"
        "crypto-vrf hsm-vlan host-allowlist\n"
        "fips-140-3 m-of-n tamper-zeroize\n"
        "ha-group partition-sync cross-az\n"
        "oob-mgmt default-admin-disabled rbac\n"
        "syslog siem audit-log-sign\n"
    )
    res = HSM.audit_hsm_kms_transport(hardened)
    assert res["vendor"] == "thales_luna_hsm"
    assert res["hsm_transport_score"] == 100
    assert res["hsm_transport_grade"] == "A"
    assert res["fips_hsm_ready"] is True
    md = HSM.render_hsm_kms_transport_markdown(res)
    assert "Network-Attached HSM & KMS Transport Security Audit" in md

    weak = "thales luna kmip-plaintext\n"
    bad = HSM.audit_hsm_kms_transport(weak)
    assert bad["hsm_transport_score"] < 40
    assert bad["fips_hsm_ready"] is False


def test_hsm_kms_transport_empty_raises():
    with pytest.raises(ValueError):
        HSM.audit_hsm_kms_transport("")
