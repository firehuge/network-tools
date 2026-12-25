"""Tests for MMIT v8.4+ ZTNA/IAP, DNS Exfil/DGA, NPB/NDR TAP & Firewall Change Governance suite."""
from app.p4.fw_ztna_iap_device_trust_auditor import audit_ztna_iap, render_ztna_iap_md
from app.p4.fw_dns_exfiltration_dga_tunneling_auditor import audit_dns_exfiltration, render_dns_exfiltration_md
from app.p4.fw_network_packet_broker_ndr_tap_auditor import audit_npb_ndr_tap, render_npb_ndr_tap_md
from app.p4.fw_firewall_rule_change_governance_cab_auditor import audit_fw_change_governance, render_fw_change_governance_md


def test_ztna_iap_device_trust():
    res = audit_ztna_iap()
    assert res["policies_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "ZTNA & Identity-Aware Proxy" in render_ztna_iap_md(res)


def test_dns_exfiltration_dga_tunneling():
    res = audit_dns_exfiltration()
    assert res["zones_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "DNS Tunneling, DGA" in render_dns_exfiltration_md(res)


def test_npb_ndr_tap_visibility():
    res = audit_npb_ndr_tap()
    assert res["fabrics_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Network Packet Broker" in render_npb_ndr_tap_md(res)


def test_fw_change_governance_cab():
    res = audit_fw_change_governance()
    assert res["changes_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Firewall Rule Change Governance" in render_fw_change_governance_md(res)
