"""Tests for v1560 Firewall & Network Suite (FWV60A-FWV60D): DPU, SDP/SPA, HW-RoT, SRv6."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_smartnic_dpu_hardware_offload_firewall_isolation_auditor as FWV60A,
    fw_enterprise_sdp_single_packet_authorization_spa_dark_cloud_auditor as FWV60B,
    fw_enterprise_network_hardware_rot_sudi_tpm2_secure_boot_firmware_auditor as FWV60C,
    fw_enterprise_segment_routing_srv6_srmpls_sid_boundary_hmac_auditor as FWV60D,
)


def test_fwv60a_dpu_smartnic_audit_and_md():
    rep = FWV60A.audit_dpu_smartnic_firewall()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    md = FWV60A.render_markdown(rep)
    assert "SmartNIC / DPU" in md


def test_fwv60b_sdp_spa_audit_and_md():
    rep = FWV60B.audit_sdp_spa_dark_cloud()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    md = FWV60B.render_markdown(rep)
    assert "Software-Defined Perimeter" in md


def test_fwv60c_net_hwrot_audit_and_md():
    rep = FWV60C.audit_net_hwrot_secure_boot()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    md = FWV60C.render_markdown(rep)
    assert "Hardware Root-of-Trust" in md


def test_fwv60d_srv6_srmpls_audit_and_md():
    rep = FWV60D.audit_srv6_srmpls_boundary()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    md = FWV60D.render_markdown(rep)
    assert "Segment Routing" in md
