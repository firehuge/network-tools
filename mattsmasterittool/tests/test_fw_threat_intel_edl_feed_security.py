"""Unit tests for NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Auditor."""
import pytest
from app.p4 import fw_threat_intel_edl_feed_security as EDL


def test_edl_hardened_and_weak():
    hardened = (
        "set external-list c2-block url https://feeds.example.org/c2.txt certificate-profile strict-ca\n"
        "set external-list c2-block client-cert mtls recurring five-minute retain-cache\n"
        "# bidirectional inbound outbound action deny edl block-c2 log-setting siem\n"
    )
    res = EDL.audit_threat_intel_edl_feeds(hardened)
    assert res["vendor"] == "paloalto_edl"
    assert res["edl_security_score"] == 100
    assert res["edl_security_grade"] == "A"
    assert res["cisa_ais_edl_ready"] is True
    md = EDL.render_threat_intel_edl_markdown(res)
    assert "NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Audit" in md

    weak = "set external-list open-feed url http://feeds.example.org/raw.txt verify-cert disable\n"
    bad = EDL.audit_threat_intel_edl_feeds(weak)
    assert bad["edl_security_score"] < 40
    assert bad["cisa_ais_edl_ready"] is False


def test_edl_empty_raises():
    with pytest.raises(ValueError):
        EDL.audit_threat_intel_edl_feeds("")
