"""Tests for MMIT v8.5+ CDN Edge, NetOps GitOps, Guest/BYOD & 5G/Starlink Backup WAN suite."""
from app.p4.fw_cdn_edge_bot_ddos_waf_auditor import audit_cdn_edge, render_cdn_edge_md
from app.p4.fw_network_automation_gitops_drift_auditor import audit_netops_gitops, render_netops_gitops_md
from app.p4.fw_guest_byod_captive_portal_isolation_auditor import audit_guest_byod, render_guest_byod_md
from app.p4.fw_branch_cellular_5g_starlink_failover_auditor import audit_backup_wan, render_backup_wan_md


def test_cdn_edge_bot_ddos_waf():
    res = audit_cdn_edge()
    assert res["distributions_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "CDN Edge, Origin-Shield" in render_cdn_edge_md(res)


def test_netops_gitops_drift_guard():
    res = audit_netops_gitops()
    assert res["pipelines_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Network-as-Code GitOps" in render_netops_gitops_md(res)


def test_guest_byod_captive_isolation():
    res = audit_guest_byod()
    assert res["enclaves_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Guest Wi-Fi, BYOD" in render_guest_byod_md(res)


def test_branch_cellular_starlink_failover():
    res = audit_backup_wan()
    assert res["branches_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Branch 5G/LTE & LEO Satellite" in render_backup_wan_md(res)
