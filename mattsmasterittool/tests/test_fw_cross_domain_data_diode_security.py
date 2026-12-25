"""Unit tests for Cross-Domain Solution & Unidirectional Data Diode Security Auditor."""
import pytest
from app.p4 import fw_cross_domain_data_diode_security as CDS


def test_cross_domain_diode_hardened_and_weak():
    hardened = (
        "owl-diode tx-only optical-diode hardware-air-gap\n"
        "cdr content-disarm schema-validation av-scan\n"
        "protocol-break low-side-proxy high-side-proxy\n"
        "sha-256 signature-verify\n"
        "no-dual-homed usb-disable airgap-strict\n"
        "syslog siem tamper-alarm immutable-audit\n"
    )
    res = CDS.audit_cross_domain_data_diode(hardened)
    assert res["vendor"] == "owl_cyber_defense"
    assert res["cds_diode_score"] == 100
    assert res["cds_diode_grade"] == "A"
    assert res["nsa_rtb_ready"] is True
    md = CDS.render_cross_domain_diode_markdown(res)
    assert "Cross-Domain Solution & Unidirectional Data Diode Security Audit" in md

    weak = "owl-diode return-channel enable dual-homed allow\n"
    bad = CDS.audit_cross_domain_data_diode(weak)
    assert bad["cds_diode_score"] < 40
    assert bad["nsa_rtb_ready"] is False


def test_cross_domain_diode_empty_raises():
    with pytest.raises(ValueError):
        CDS.audit_cross_domain_data_diode("")
