"""Unit tests for v15.3.0 Firewall Suite (NAC ISE/ClearPass IoT & CoA, Firewall Rule Hygiene & Shadow Pruning, Outbound TLS 1.3 Decrypt Privacy, Inter-Site WAN IPsec/WireGuard Crypto)."""
from app.p4.fw_enterprise_nac_ise_clearpass_iot_profiling_quarantine_coa_auditor import audit_nac_ise_clearpass_iot_coa, render_markdown as md_nac
from app.p4.fw_enterprise_firewall_rule_hygiene_shadow_unused_cleanup_tufin_algosec_auditor import audit_fw_rule_hygiene_shadow_unused, render_markdown as md_hyg
from app.p4.fw_enterprise_ssl_tls_decryption_forward_proxy_cert_pinning_privacy_auditor import audit_fw_outbound_tls_decrypt_privacy, render_markdown as md_tls
from app.p4.fw_enterprise_bgp_evpn_dci_wan_encryption_ipsec_wireguard_mtu_auditor import audit_wan_dci_ipsec_wireguard_crypto, render_markdown as md_wan


def test_nac_ise_clearpass_iot_coa_auditor():
    rep = audit_nac_ise_clearpass_iot_coa()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise NAC (Cisco ISE / Aruba ClearPass / Forescout) IoT & CoA Audit" in md_nac(rep)


def test_fw_rule_hygiene_shadow_unused_auditor():
    rep = audit_fw_rule_hygiene_shadow_unused()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall Rule Hygiene, Shadow/Unused Pruning & Governance Audit" in md_hyg(rep)


def test_fw_outbound_tls_decrypt_privacy_auditor():
    rep = audit_fw_outbound_tls_decrypt_privacy()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Outbound TLS 1.3 Inspection (Forward Proxy / SSL Decrypt) Audit" in md_tls(rep)


def test_wan_dci_ipsec_wireguard_crypto_auditor():
    rep = audit_wan_dci_ipsec_wireguard_crypto()
    assert rep["total_corridors"] == 2
    assert rep["critical_corridors"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Inter-Site WAN / Direct-Connect IPsec & WireGuard Crypto Audit" in md_wan(rep)
