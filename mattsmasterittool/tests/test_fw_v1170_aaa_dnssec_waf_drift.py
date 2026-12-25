"""Unit tests for v11.7.0 Firewall Suite (Device AAA/TACACS+, DNSSEC/AXFR/CNAME, WAF OWASP CRS Virtual-Patching, Net Config Backup/Drift)."""
from app.p4.fw_enterprise_tacacs_radius_aaa_network_device_admin_auditor import audit_network_device_aaa, render_markdown as md_aaa
from app.p4.fw_enterprise_dnssec_authoritative_zone_signing_transfer_auditor import audit_dnssec_axfr_dangling_cname, render_markdown as md_dns
from app.p4.fw_enterprise_waf_owasp_crs_virtual_patching_zero_day_auditor import audit_waf_owasp_crs_virtual_patching, render_markdown as md_waf
from app.p4.fw_enterprise_network_config_backup_drift_golden_baseline_auditor import audit_net_config_backup_drift, render_markdown as md_drift


def test_network_device_aaa_auditor():
    rep = audit_network_device_aaa()
    assert rep["total_groups"] == 2
    assert rep["critical_groups"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Device AAA (TACACS+ / RADSEC / Command Accounting) Audit" in md_aaa(rep)


def test_dnssec_axfr_dangling_cname_auditor():
    rep = audit_dnssec_axfr_dangling_cname()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Authoritative DNSSEC Signing, AXFR/TSIG & Dangling-CNAME Audit" in md_dns(rep)


def test_waf_owasp_crs_virtual_patching_auditor():
    rep = audit_waf_owasp_crs_virtual_patching()
    assert rep["total_policies"] == 2
    assert rep["critical_policies"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise WAF OWASP CRS Blocking-Mode, Virtual-Patching & Zero-Day SLA Audit" in md_waf(rep)


def test_net_config_backup_drift_auditor():
    rep = audit_net_config_backup_drift()
    assert rep["total_fleets"] == 2
    assert rep["critical_fleets"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Device Config Backup, Encrypted Vault & Drift-Detection Audit" in md_drift(rep)
