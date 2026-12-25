"""Unit tests for v11.8.0 Firewall Suite (SWG TLS/DLP/Shadow-AI, PAM Bastion SSH/RDP, Email DMARC/MTA-STS/DANE, WAN Optical L1/Diversity)."""
from app.p4.fw_enterprise_swg_tls_decrypt_dlp_shadow_ai_egress_auditor import audit_swg_tls_dlp_shadow_ai, render_markdown as md_swg
from app.p4.fw_enterprise_ssh_rdp_pam_bastion_session_recording_auditor import audit_pam_bastion_session_recording, render_markdown as md_pam
from app.p4.fw_enterprise_email_gateway_dmarc_mta_sts_dane_tlsrpt_auditor import audit_email_perimeter_dmarc_mtasts, render_markdown as md_mail
from app.p4.fw_enterprise_wan_optical_sdh_otn_l1_macsec_tamper_auditor import audit_wan_optical_l1_diversity, render_markdown as md_wan


def test_swg_tls_dlp_shadow_ai_auditor():
    rep = audit_swg_tls_dlp_shadow_ai()
    assert rep["total_tenants"] == 2
    assert rep["critical_tenants"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Secure Web Gateway (SWG) TLS Decryption, DLP & Shadow-AI Audit" in md_swg(rep)


def test_pam_bastion_session_recording_auditor():
    rep = audit_pam_bastion_session_recording()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise PAM Bastion / Jump-Host (SSH & RDP) Zero-Standing-Priv Audit" in md_pam(rep)


def test_email_perimeter_dmarc_mtasts_auditor():
    rep = audit_email_perimeter_dmarc_mtasts()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Email Perimeter (DMARC p=reject, MTA-STS, DANE & TLS-RPT) Audit" in md_mail(rep)


def test_wan_optical_l1_diversity_auditor():
    rep = audit_wan_optical_l1_diversity()
    assert rep["total_circuits"] == 2
    assert rep["critical_circuits"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Carrier WAN / Optical L1 DWDM Encryption, BFD & Diversity Audit" in md_wan(rep)
