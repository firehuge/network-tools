"""Tests for v1570 Firewall & Network Suite (FWV61A-FWV61D): BMP, L2VPN, IoMT, PACS."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_bgp_monitoring_protocol_bmp_rfc7854_route_hijack_auditor as FWV61A,
    fw_enterprise_l2vpn_vpls_evpn_vpws_pseudowire_isolation_auditor as FWV61B,
    fw_enterprise_healthcare_iomt_dicom_hl7_clinical_vlan_isolation_auditor as FWV61C,
    fw_enterprise_physical_security_pacs_lenel_genetec_onvif_vlan_auditor as FWV61D,
)


def test_fwv61a_bgp_bmp_audit_and_md():
    rep = FWV61A.audit_bgp_bmp_telemetry()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "BGP Monitoring Protocol" in FWV61A.render_markdown(rep)


def test_fwv61b_l2vpn_pw_audit_and_md():
    rep = FWV61B.audit_l2vpn_pseudowire_isolation()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "L2VPN / VPLS" in FWV61B.render_markdown(rep)


def test_fwv61c_iomt_clinical_audit_and_md():
    rep = FWV61C.audit_healthcare_iomt_clinical()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Healthcare Medical IoMT" in FWV61C.render_markdown(rep)


def test_fwv61d_pacs_onvif_audit_and_md():
    rep = FWV61D.audit_pacs_onvif_isolation()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Physical Security PACS" in FWV61D.render_markdown(rep)
