"""Unit tests for v13.8.0 Firewall Suite (VoIP/SBC SIPS/SRTP/Toll-Fraud, Storage SAN/iSCSI/NVMe-oF Isolation, OOB/BMC iDRAC/iLO/IPMI, IPv6 Dual-Stack RA-Guard Parity)."""
from app.p4.fw_enterprise_voip_sip_sbc_sips_srtp_toll_fraud_perimeter_auditor import audit_voip_sbc_sips_srtp_toll_fraud, render_markdown as md_voip
from app.p4.fw_enterprise_storage_san_iscsi_nvmeof_fc_zoning_isolation_auditor import audit_storage_san_iscsi_nvmeof_isolation, render_markdown as md_storage
from app.p4.fw_enterprise_oob_console_server_bmc_idrac_ilo_ipmi_isolation_auditor import audit_oob_bmc_idrac_ilo_console, render_markdown as md_oob
from app.p4.fw_enterprise_ipv6_dualstack_ra_guard_dhcpv6_firewall_parity_auditor import audit_ipv6_dualstack_raguard_parity, render_markdown as md_ipv6


def test_voip_sbc_sips_srtp_toll_fraud_auditor():
    rep = audit_voip_sbc_sips_srtp_toll_fraud()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise VoIP / UCaaS SIP Trunk, SBC, SIPS/SRTP & Toll-Fraud Audit" in md_voip(rep)


def test_storage_san_iscsi_nvmeof_isolation_auditor():
    rep = audit_storage_san_iscsi_nvmeof_isolation()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Storage Network (SAN / iSCSI / NVMe-oF / NFSv4) Isolation Audit" in md_storage(rep)


def test_oob_bmc_idrac_ilo_console_auditor():
    rep = audit_oob_bmc_idrac_ilo_console()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise OOB Console Server & BMC / iDRAC / iLO / IPMI Isolation Audit" in md_oob(rep)


def test_ipv6_dualstack_raguard_parity_auditor():
    rep = audit_ipv6_dualstack_raguard_parity()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & DHCPv6-Shield Audit" in md_ipv6(rep)
