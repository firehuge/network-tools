"""Tests for MMIT v8.3+ Email SEG, VoIP SBC, PAM Bastion & WAN MACsec suite."""
from app.p4.fw_email_gateway_smtp_tls_dmarc_auditor import audit_email_gateway, render_email_gateway_md
from app.p4.fw_voip_sip_tls_srtp_sbc_auditor import audit_voip_sbc, render_voip_sbc_md
from app.p4.fw_bastion_jumpbox_pam_session_auditor import audit_bastion_pam, render_bastion_pam_md
from app.p4.fw_wan_mpls_macsec_link_encryption_auditor import audit_wan_macsec, render_wan_macsec_md


def test_email_gateway_smtp_tls_dmarc():
    res = audit_email_gateway()
    assert res["gateways_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Email Security Gateway" in render_email_gateway_md(res)


def test_voip_sip_tls_srtp_sbc():
    res = audit_voip_sbc()
    assert res["sbcs_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Enterprise VoIP / SIP-TLS" in render_voip_sbc_md(res)


def test_bastion_jumpbox_pam_session():
    res = audit_bastion_pam()
    assert res["bastions_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Network Bastion, Jumpbox" in render_bastion_pam_md(res)


def test_wan_mpls_macsec_link_encryption():
    res = audit_wan_macsec()
    assert res["circuits_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "WAN MPLS, Dark Fiber" in render_wan_macsec_md(res)
