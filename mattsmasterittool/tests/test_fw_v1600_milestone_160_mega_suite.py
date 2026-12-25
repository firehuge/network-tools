"""Tests for v1600 Milestone Firewall & Network Suite (FWV62A-FWV62D)."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_network_digital_twin_forward_suzieq_reachability_ci_auditor as FWV62A,
    fw_enterprise_netops_automation_vault_netbox_ephemeral_secrets_auditor as FWV62B,
    fw_enterprise_carrier_ethernet_mef30_uni_l2cp_policing_isolation_auditor as FWV62C,
    fw_enterprise_low_latency_trading_fix_itch_fpga_kernel_bypass_auditor as FWV62D,
)


def test_fwv62a_digital_twin_audit_and_md():
    rep = FWV62A.audit_net_digital_twin()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Digital Twin" in FWV62A.render_markdown(rep)


def test_fwv62b_netops_vault_audit_and_md():
    rep = FWV62B.audit_netops_vault_sot()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "NetOps Automation" in FWV62B.render_markdown(rep)


def test_fwv62c_carrier_eth_mef30_audit_and_md():
    rep = FWV62C.audit_carrier_ethernet_mef30()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Carrier Ethernet" in FWV62C.render_markdown(rep)


def test_fwv62d_trading_fpga_audit_and_md():
    rep = FWV62D.audit_low_latency_trading_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "Low-Latency Financial Trading" in FWV62D.render_markdown(rep)
