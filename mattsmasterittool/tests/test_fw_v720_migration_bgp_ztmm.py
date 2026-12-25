"""Unit tests for Vendor Migration Readiness, BGP RPKI Guard, and CISA ZTMM 2.0 Assessor."""
from __future__ import annotations

from app.p4.fw_bgp_route_leak_rpki_guard import audit_bgp_rpki_guard, render_bgp_rpki_markdown
from app.p4.fw_vendor_migration_readiness import assess_vendor_migration, render_vendor_migration_markdown
from app.p4.fw_zero_trust_segmentation_maturity import assess_ztmm_network_maturity, render_ztmm_maturity_markdown


def test_vendor_migration_readiness_detects_complex_constructs():
    cfg = "set vsys vsys1\nset application-group web\nset external-list edl-block\nwhen HTTP_REQUEST { pool p1 }\n"
    res = assess_vendor_migration(cfg, "panos", "fortios")
    assert res["manual_review_items"] >= 3
    assert res["estimated_hours"] > 20
    assert "PANOS" in render_vendor_migration_markdown(res)


def test_bgp_rpki_guard_flags_unprotected_peer():
    res = audit_bgp_rpki_guard([
        {"asn": "64512", "name": "isp-primary", "max_prefix_limit": 0, "rpki_rov_enabled": False, "irr_prefix_filter": False, "bogon_filter": False, "md5_or_ao_auth": False, "gtsm_ttl_sec": False},
    ])
    assert res["manrs_compliant"] is False
    assert res["missing_rpki_rov"] == 1
    assert "isp-primary" in render_bgp_rpki_markdown(res)


def test_ztmm_network_maturity_maps_100_domains():
    res = assess_ztmm_network_maturity("set deviceconfig system hostname fw1\n")
    assert res["domains_mapped"] == 100
    assert len(res["sub_pillars"]) == 5
    assert res["overall_stage"] in ("Traditional", "Initial", "Advanced", "Optimal")
    assert "CISA ZTMM 2.0" in render_ztmm_maturity_markdown(res)
