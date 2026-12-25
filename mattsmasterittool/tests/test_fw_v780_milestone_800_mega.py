"""Unit tests for IPv6 Parity, Service Mesh mTLS, Firmware/KEV Lifecycle & Network DR Scorer."""
from __future__ import annotations

from app.p4.fw_firewall_ha_firmware_cve_lifecycle_auditor import audit_fw_firmware_lifecycle, render_fw_lifecycle_markdown
from app.p4.fw_ipv6_dual_stack_parity_auditor import audit_ipv6_dual_stack_parity, render_ipv6_parity_markdown
from app.p4.fw_network_resilience_dr_tabletop_scorer import render_network_dr_markdown, score_network_dr_readiness
from app.p4.fw_service_mesh_mtls_east_west_auditor import audit_service_mesh_mtls, render_service_mesh_markdown


def test_ipv6_parity_flags_dual_stack_gap():
    res = audit_ipv6_dual_stack_parity([
        {"name": "eth1/1", "ipv4_acl_present": True, "ipv6_acl_parity": False, "ra_guard_enabled": False, "dhcpv6_guard_enabled": False, "ndp_inspection_enabled": False, "ipv6_tunnel_blocked": False},
    ])
    assert res["ipv6_compliant"] is False
    assert res["parity_gap_interfaces"] == 1
    assert "eth1/1" in render_ipv6_parity_markdown(res)


def test_service_mesh_flags_permissive_mtls():
    res = audit_service_mesh_mtls([
        {"name": "istio-prod", "strict_mtls_enforced": False, "spiffe_id_rotation_hours": 72, "l7_authz_default_deny": False, "egress_gateway_enforced": False, "permissive_fallback_disabled": False},
    ])
    assert res["nist_800_204b_ready"] is False
    assert res["permissive_mtls_meshes"] == 1
    assert "istio-prod" in render_service_mesh_markdown(res)


def test_fw_lifecycle_flags_kev_and_eol():
    res = audit_fw_firmware_lifecycle([
        {"name": "fw-edge-02", "vendor": "panos", "firmware_version": "10.1.0", "eol_days_remaining": -10, "open_kev_cves": 2, "ha_config_in_sync": False, "backup_age_days": 30, "signed_image_verified": False},
    ])
    assert res["fleet_lifecycle_healthy"] is False
    assert res["kev_exposed_firewalls"] == 1
    assert "fw-edge-02" in render_fw_lifecycle_markdown(res)


def test_network_dr_flags_rto_breach_and_missing_golden():
    res = score_network_dr_readiness([
        {"site": "dc-primary", "rto_target_min": 15, "last_failover_actual_min": 45, "golden_config_immutable_backup": False, "oob_cellular_fallback": False, "dual_carrier_bgp_tested": False, "tabletop_age_days": 300},
    ])
    assert res["dr_certified"] is False
    assert res["rto_breach_sites"] == 1
    assert "dc-primary" in render_network_dr_markdown(res)
