"""Unit tests for v14.7.0 Firewall Suite (Edge Reverse Proxy Smuggling/H2, BGP RPKI ROV/OTC Route-Leak, Network Telemetry gNMI/IPFIX SIEM, OT/ICS SCADA Purdue/Data-Diode)."""
from app.p4.fw_enterprise_reverse_proxy_envoy_nginx_haproxy_http_smuggling_h2_auditor import audit_edge_proxy_http_smuggling_h2, render_markdown as md_proxy
from app.p4.fw_enterprise_bgp_rpki_rov_irr_aspa_route_leak_hijack_auditor import audit_bgp_rpki_rov_aspa_route_leak, render_markdown as md_bgp
from app.p4.fw_enterprise_network_telemetry_streaming_gnmi_ipfix_sflow_siem_pipeline_auditor import audit_net_telemetry_gnmi_ipfix_siem, render_markdown as md_telem
from app.p4.fw_enterprise_ot_ics_scada_modbus_dnp3_iec61850_purdue_diode_auditor import audit_ot_ics_scada_purdue_diode, render_markdown as md_ot


def test_edge_proxy_http_smuggling_h2_auditor():
    rep = audit_edge_proxy_http_smuggling_h2()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge Reverse Proxy (Envoy / NGINX / HAProxy) HTTP Smuggling & H2 Audit" in md_proxy(rep)


def test_bgp_rpki_rov_aspa_route_leak_auditor():
    rep = audit_bgp_rpki_rov_aspa_route_leak()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Internet Edge BGP RPKI ROV, IRR, ASPA Route-Leak & Hijack Audit" in md_bgp(rep)


def test_net_telemetry_gnmi_ipfix_siem_auditor():
    rep = audit_net_telemetry_gnmi_ipfix_siem()
    assert rep["total_pipelines"] == 2
    assert rep["critical_pipelines"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Telemetry Streaming (gNMI / IPFIX / sFlow) SIEM Pipeline Audit" in md_telem(rep)


def test_ot_ics_scada_purdue_diode_auditor():
    rep = audit_ot_ics_scada_purdue_diode()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise OT / ICS / SCADA Purdue Level 0-3 Deep-Packet FW & Data-Diode Audit" in md_ot(rep)
