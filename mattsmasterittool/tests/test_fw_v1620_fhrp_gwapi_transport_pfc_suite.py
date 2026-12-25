"""Tests for v1620 Firewall & Network Suite (FWV64A-FWV64D): FHRP, K8s Gateway API, Transport OT, RoCEv2 PFC."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_fhrp_vrrpv3_hsrpv2_glbp_first_hop_hijack_auditor as FWV64A,
    fw_enterprise_k8s_gateway_api_referencegrant_envoy_httproute_auditor as FWV64B,
    fw_enterprise_transportation_aviation_rail_maritime_ot_perimeter_auditor as FWV64C,
    fw_enterprise_rdma_rocev2_lossless_pfc_ecn_dcqcn_congestion_guard_auditor as FWV64D,
)


def test_fwv64a_fhrp_gateway_audit_and_md():
    rep = FWV64A.audit_fhrp_first_hop_security()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "FHRP" in FWV64A.render_markdown(rep)


def test_fwv64b_k8s_gateway_api_audit_and_md():
    rep = FWV64B.audit_k8s_gateway_api()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Gateway API" in FWV64B.render_markdown(rep)


def test_fwv64c_transport_ot_audit_and_md():
    rep = FWV64C.audit_transportation_ot_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Transportation OT" in FWV64C.render_markdown(rep)


def test_fwv64d_rocev2_pfc_audit_and_md():
    rep = FWV64D.audit_rocev2_pfc_ecn_guard()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "RDMA / RoCEv2" in FWV64D.render_markdown(rep)
