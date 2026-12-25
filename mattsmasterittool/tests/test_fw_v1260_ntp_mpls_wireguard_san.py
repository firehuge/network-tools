"""Unit tests for v12.6.0 Firewall Suite (NTP/NTS/PTP Time Sync, MPLS L3VPN VRF RT Isolation, WireGuard Mesh Key-Rot/ACL, SAN FC/iSCSI/NVMe-oF Zoning)."""
from app.p4.fw_enterprise_ntp_nts_ptp_authenticated_time_sync_integrity_auditor import audit_ntp_nts_ptp_time_sync, render_markdown as md_ntp
from app.p4.fw_enterprise_mpls_vrf_l3vpn_route_target_leak_isolation_auditor import audit_mpls_vrf_rt_isolation, render_markdown as md_mpls
from app.p4.fw_enterprise_wireguard_mesh_overlay_key_rotation_peer_acl_auditor import audit_wireguard_mesh_key_acl, render_markdown as md_wg
from app.p4.fw_enterprise_fibre_channel_iscsi_san_storage_fabric_zoning_auditor import audit_san_storage_fabric_zoning, render_markdown as md_san


def test_ntp_nts_ptp_time_sync_auditor():
    rep = audit_ntp_nts_ptp_time_sync()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Authenticated NTP / NTS / PTP Time-Sync Integrity & Drift Audit" in md_ntp(rep)


def test_mpls_vrf_rt_isolation_auditor():
    rep = audit_mpls_vrf_rt_isolation()
    assert rep["total_backbones"] == 2
    assert rep["critical_backbones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise MPLS L3VPN VRF Route-Target Leak, Inter-VRF Firewall & PE Audit" in md_mpls(rep)


def test_wireguard_mesh_key_acl_auditor():
    rep = audit_wireguard_mesh_key_acl()
    assert rep["total_overlays"] == 2
    assert rep["critical_overlays"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise WireGuard Mesh Overlay, Ephemeral Key Rotation & Peer-ACL Audit" in md_wg(rep)


def test_san_storage_fabric_zoning_auditor():
    rep = audit_san_storage_fabric_zoning()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SAN Storage Fabric (Fibre Channel / iSCSI / NVMe-oF) Zoning Audit" in md_san(rep)
