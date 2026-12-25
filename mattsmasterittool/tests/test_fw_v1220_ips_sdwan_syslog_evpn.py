"""Unit tests for v12.2.0 Firewall Suite (Inline IPS/CVE Freshness, SD-WAN VRF/DIA, Syslog-TLS RFC5425, DC VXLAN/EVPN)."""
from app.p4.fw_enterprise_ips_ids_signature_tuning_false_positive_sla_auditor import audit_inline_ips_cve_freshness, render_markdown as md_ips
from app.p4.fw_enterprise_sdwan_overlay_segmentation_dia_breakout_auditor import audit_sdwan_overlay_vrf_dia, render_markdown as md_sdwan
from app.p4.fw_enterprise_network_time_syslog_tls_rfc5425_siem_pipeline_auditor import audit_fw_syslog_tls_pipeline, render_markdown as md_sys
from app.p4.fw_enterprise_datacenter_leaf_spine_vxlan_evpn_microseg_auditor import audit_dc_vxlan_evpn_fabric, render_markdown as md_evpn


def test_inline_ips_cve_freshness_auditor():
    rep = audit_inline_ips_cve_freshness()
    assert rep["total_groups"] == 2
    assert rep["critical_groups"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Inline IPS/IDS Signature Freshness, CVE Blocking & Decrypted-Stream Audit" in md_ips(rep)


def test_sdwan_overlay_vrf_dia_auditor():
    rep = audit_sdwan_overlay_vrf_dia()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SD-WAN Overlay VRF Segmentation, Local DIA & Control-Plane Audit" in md_sdwan(rep)


def test_fw_syslog_tls_pipeline_auditor():
    rep = audit_fw_syslog_tls_pipeline()
    assert rep["total_pipelines"] == 2
    assert rep["critical_pipelines"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall Syslog-over-TLS (RFC 5425), Buffer & Silence-Alert Audit" in md_sys(rep)


def test_dc_vxlan_evpn_fabric_auditor():
    rep = audit_dc_vxlan_evpn_fabric()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Data-Center VXLAN/EVPN Fabric, VTEP Auth & Underlay Isolation Audit" in md_evpn(rep)
