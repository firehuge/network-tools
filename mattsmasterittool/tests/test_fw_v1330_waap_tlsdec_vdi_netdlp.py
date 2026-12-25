"""Unit tests for v13.3.0 Firewall Suite (API GW/WAAP Schema & BOLA, Outbound TLS Decryption Governance, VDI/DaaS Gateway & Clipboard DLP, Network DLP ICAP/SMTP/SFTP)."""
from app.p4.fw_enterprise_api_gateway_waf_graphql_bola_rate_limit_schema_auditor import audit_api_gw_waap_schema_bola, render_markdown as md_waap
from app.p4.fw_enterprise_outbound_tls_ssl_decryption_inspection_bypass_governance_auditor import audit_tls_decrypt_inspection_gov, render_markdown as md_tls
from app.p4.fw_enterprise_vdi_daas_citrix_omnissa_avd_gateway_clipboard_egress_auditor import audit_vdi_daas_gateway_dlp, render_markdown as md_vdi
from app.p4.fw_enterprise_network_dlp_icap_smtp_sftp_egress_exfiltration_auditor import audit_net_dlp_icap_egress_exfil, render_markdown as md_dlp


def test_api_gw_waap_schema_bola_auditor():
    rep = audit_api_gw_waap_schema_bola()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise API Gateway & WAAP Schema Validation, GraphQL & BOLA Rate-Limit Audit" in md_waap(rep)


def test_tls_decrypt_inspection_gov_auditor():
    rep = audit_tls_decrypt_inspection_gov()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Outbound TLS 1.3 SSL-Decryption Inspection & Privacy-Bypass Audit" in md_tls(rep)


def test_vdi_daas_gateway_dlp_auditor():
    rep = audit_vdi_daas_gateway_dlp()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise VDI / DaaS Gateway (Citrix / Omnissa / AVD) Egress & Clipboard-DLP Audit" in md_vdi(rep)


def test_net_dlp_icap_egress_exfil_auditor():
    rep = audit_net_dlp_icap_egress_exfil()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network DLP (ICAP / SMTP-TLS / SFTP / Web-Upload) Exfiltration Audit" in md_dlp(rep)
