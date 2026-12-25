"""Unit tests for v15.4.0 Firewall Suite (BGP FlowSpec/RTBH, Firewall HA State-Sync, Network Management Plane TACACS+/SNMPv3/NETCONF, Kubernetes eBPF CNI NetworkPolicy)."""
from app.p4.fw_enterprise_bgp_flowspec_rtbh_automated_ddos_edge_filter_auditor import audit_bgp_flowspec_rtbh_ddos_edge, render_markdown as md_fs
from app.p4.fw_enterprise_perimeter_firewall_ha_state_sync_active_passive_failover_auditor import audit_fw_ha_statesync_splitbrain_failover, render_markdown as md_ha
from app.p4.fw_enterprise_network_management_plane_snmpv3_netconf_tacacs_aaa_auditor import audit_net_mgmt_tacacs_snmpv3_netconf, render_markdown as md_mgmt
from app.p4.fw_enterprise_kubernetes_cilium_calico_ebpf_cni_network_policy_egress_auditor import audit_k8s_cilium_calico_ebpf_netpol, render_markdown as md_k8s


def test_bgp_flowspec_rtbh_ddos_edge_auditor():
    rep = audit_bgp_flowspec_rtbh_ddos_edge()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise BGP FlowSpec (RFC 8955) & RTBH Edge DDoS Filter Audit" in md_fs(rep)


def test_fw_ha_statesync_splitbrain_failover_auditor():
    rep = audit_fw_ha_statesync_splitbrain_failover()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall HA State-Sync, Split-Brain & Failover Resilience Audit" in md_ha(rep)


def test_net_mgmt_tacacs_snmpv3_netconf_auditor():
    rep = audit_net_mgmt_tacacs_snmpv3_netconf()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Management Plane (TACACS+ AAA, SNMPv3 & NETCONF) Audit" in md_mgmt(rep)


def test_k8s_cilium_calico_ebpf_netpol_auditor():
    rep = audit_k8s_cilium_calico_ebpf_netpol()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Kubernetes eBPF CNI (Cilium / Calico) NetworkPolicy & Egress Audit" in md_k8s(rep)
