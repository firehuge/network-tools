"""Unit tests for v12.3.0 Firewall Suite (FW HA Failover Parity, OOB Console LTE Break-Glass, DoH/DoT Bypass & Sinkhole, Guest Wi-Fi Isolation)."""
from app.p4.fw_enterprise_firewall_ha_cluster_stateful_failover_splitbrain_auditor import audit_fw_ha_stateful_failover, render_markdown as md_ha
from app.p4.fw_enterprise_oob_console_server_cellular_lte_breakglass_auditor import audit_oob_console_breakglass, render_markdown as md_oob
from app.p4.fw_enterprise_zero_trust_dns_over_https_doh_bypass_sinkhole_auditor import audit_doh_dot_bypass_sinkhole, render_markdown as md_doh
from app.p4.fw_enterprise_branch_guest_wifi_captive_portal_client_isolation_auditor import audit_guest_wifi_client_isolation, render_markdown as md_wifi


def test_fw_ha_stateful_failover_auditor():
    rep = audit_fw_ha_stateful_failover()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall HA Cluster Stateful-Failover, Split-Brain & Parity Audit" in md_ha(rep)


def test_oob_console_breakglass_auditor():
    rep = audit_oob_console_breakglass()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Out-of-Band (OOB) Console Server, Cellular Failover & Break-Glass Audit" in md_oob(rep)


def test_doh_dot_bypass_sinkhole_auditor():
    rep = audit_doh_dot_bypass_sinkhole()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DoH / DoT Bypass Prevention, Resolver Pinning & Sinkhole Audit" in md_doh(rep)


def test_guest_wifi_client_isolation_auditor():
    rep = audit_guest_wifi_client_isolation()
    assert rep["total_ssids"] == 2
    assert rep["critical_ssids"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Guest Wi-Fi Captive Portal, L2 Client Isolation & Bandwidth-QoS Audit" in md_wifi(rep)
