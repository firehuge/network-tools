"""Unit tests for v9.0.0 Signed Milestone Firewall Suite (Multi-Cloud Parity, Tier-0 AD, Cyber-Vault Air-Gap, CNSA 2.0 PQC)."""
from app.p4.fw_multi_cloud_firewall_policy_parity_auditor import audit_multi_cloud_fw_parity, render_markdown as md_mcpp
from app.p4.fw_active_directory_ldaps_kerberos_perimeter_auditor import audit_ad_dc_perimeter, render_markdown as md_adkp
from app.p4.fw_backup_immutable_airgap_network_vault_auditor import audit_backup_airgap_vault, render_markdown as md_bavt
from app.p4.fw_quantum_safe_bgp_macsec_ipsec_roadmap_auditor import audit_cnsa2_network_pqc, render_markdown as md_cnsa


def test_multi_cloud_fw_parity_auditor():
    rep = audit_multi_cloud_fw_parity()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Multi-Cloud Firewall Policy Parity & Drift Audit" in md_mcpp(rep)


def test_ad_dc_perimeter_auditor():
    rep = audit_ad_dc_perimeter()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Active Directory Tier-0 DC & LDAPS Perimeter Audit" in md_adkp(rep)


def test_backup_airgap_vault_auditor():
    rep = audit_backup_airgap_vault()
    assert rep["total_vaults"] == 2
    assert rep["critical_vaults"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Immutable Backup & Ransomware Cyber-Vault Air-Gap Audit" in md_bavt(rep)


def test_cnsa2_network_pqc_auditor():
    rep = audit_cnsa2_network_pqc()
    assert rep["total_fleets"] == 2
    assert rep["critical_fleets"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# NSA CNSA 2.0 Network PQC Migration & Hardware Readiness Audit" in md_cnsa(rep)
