"""Unit tests for v10.2.0 Firewall Suite (EVPN-VXLAN VTEP, Proxy PAC/WPAD, SCADA Protocol DPI, Edge WAF ATO)."""
from app.p4.fw_data_center_bgp_evpn_vxlan_vtep_auth_auditor import audit_evpn_vxlan_vtep, render_markdown as md_evpn
from app.p4.fw_enterprise_proxy_pac_wpad_spoofing_hardening_auditor import audit_proxy_pac_wpad, render_markdown as md_wpad
from app.p4.fw_scada_dnp3_modbus_iec104_protocol_dpi_auditor import audit_scada_protocol_dpi, render_markdown as md_scada
from app.p4.fw_cloud_edge_waf_api_bot_credential_stuffing_auditor import audit_edge_waf_ato, render_markdown as md_ato


def test_evpn_vxlan_vtep_auditor():
    rep = audit_evpn_vxlan_vtep()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Data Center EVPN-VXLAN VTEP Authentication & VNI Isolation Audit" in md_evpn(rep)


def test_proxy_pac_wpad_auditor():
    rep = audit_proxy_pac_wpad()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Proxy PAC / WPAD Spoofing & SSL Bypass Hardening Audit" in md_wpad(rep)


def test_scada_protocol_dpi_auditor():
    rep = audit_scada_protocol_dpi()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Industrial SCADA Protocol DPI (Modbus / DNP3 / IEC-104) Audit" in md_scada(rep)


def test_edge_waf_ato_auditor():
    rep = audit_edge_waf_ato()
    assert rep["total_properties"] == 2
    assert rep["critical_properties"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Edge WAF Credential-Stuffing, ATO & Origin Cloaking Audit" in md_ato(rep)
