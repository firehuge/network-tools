"""Unit tests for Optical DWDM / OTN Layer-1 Transport Security Auditor."""
import pytest
from app.p4 import fw_optical_dwdm_layer1_security as OPT


def test_optical_dwdm_hardened_and_weak():
    hardened = (
        "waveserver ciena aes-256-gcm fips-140-3\n"
        "key-rotation 30m x509\n"
        "otdr fiber-tap optical-power-drop\n"
        "1+1 diverse-path path-protection\n"
        "oob-dcn tacacs tls 1.3\n"
        "syslog siem snmpv3\n"
    )
    res = OPT.audit_optical_dwdm_layer1(hardened)
    assert res["vendor"] == "ciena_waveserver"
    assert res["optical_l1_score"] == 100
    assert res["optical_l1_grade"] == "A"
    assert res["csfc_optical_ready"] is True
    md = OPT.render_optical_dwdm_markdown(res)
    assert "Optical DWDM / OTN Layer-1 Transport Security Audit" in md

    weak = "waveserver encryption disable\n"
    bad = OPT.audit_optical_dwdm_layer1(weak)
    assert bad["optical_l1_score"] < 40
    assert bad["csfc_optical_ready"] is False


def test_optical_dwdm_empty_raises():
    with pytest.raises(ValueError):
        OPT.audit_optical_dwdm_layer1("")
