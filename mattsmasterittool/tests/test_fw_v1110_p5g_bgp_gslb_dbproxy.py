"""Unit tests for v11.1.0 Firewall Suite (Private 5G/CBRS MEC Slice, BGP Peering RPKI/Flowspec, GSLB ADC TLS Parity, DB Proxy SQL FW)."""
from app.p4.fw_enterprise_private_5g_cbrs_mec_slice_isolation_auditor import audit_private_5g_mec_slice, render_markdown as md_p5g
from app.p4.fw_enterprise_bgp_flowspec_rtbh_peering_filter_auditor import audit_bgp_peering_flowspec, render_markdown as md_bgp
from app.p4.fw_enterprise_load_balancer_gslb_anycast_failover_tls_auditor import audit_gslb_adc_tls_parity, render_markdown as md_gslb
from app.p4.fw_enterprise_database_proxy_wire_tls_sql_firewall_auditor import audit_db_proxy_wire_tls, render_markdown as md_db


def test_private_5g_mec_slice_auditor():
    rep = audit_private_5g_mec_slice()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Private 5G / CBRS & MEC Network-Slice Firewall Isolation Audit" in md_p5g(rep)


def test_bgp_peering_flowspec_auditor():
    rep = audit_bgp_peering_flowspec()
    assert rep["total_routers"] == 2
    assert rep["critical_routers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise BGP Peering, IRR/RPKI Prefix-Filter & Flowspec Guardrails Audit" in md_bgp(rep)


def test_gslb_adc_tls_parity_auditor():
    rep = audit_gslb_adc_tls_parity()
    assert rep["total_services"] == 2
    assert rep["critical_services"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise GSLB / Multi-Region ADC Failover & TLS Cipher Parity Audit" in md_gslb(rep)


def test_db_proxy_wire_tls_auditor():
    rep = audit_db_proxy_wire_tls()
    assert rep["total_perimeters"] == 2
    assert rep["critical_perimeters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Database Proxy, Wire-Protocol TLS & SQL Firewall Perimeter Audit" in md_db(rep)
