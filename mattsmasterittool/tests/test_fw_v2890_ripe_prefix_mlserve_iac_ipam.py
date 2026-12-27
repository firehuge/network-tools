"""Tests for Firewall v2890 (FWV174A-FWV174D)."""
from __future__ import annotations

from app.p4.fw_enterprise_live_ripe_prefix_overview_moas_fw_auditor import (
    audit_ripe_prefix_overview_moas,
    fetch_ripe_prefix_overview,
)
from app.p4.fw_enterprise_bentoml_ray_serve_kserve_seldon_ml_fw_auditor import (
    audit_bentoml_ray_serve_kserve_seldon_ml_fw_sec,
)
from app.p4.fw_enterprise_opentofu_spacelift_env0_pulumi_iac_fw_auditor import (
    audit_opentofu_spacelift_env0_pulumi_iac_fw_sec,
)
from app.p4.fw_enterprise_nautobot_infrahub_phpipam_device42_ipam_fw_auditor import (
    audit_nautobot_infrahub_phpipam_device42_ipam_fw_sec,
)


def test_fwv174a_offline_moas_and_unannounced():
    rep = audit_ripe_prefix_overview_moas({})
    assert rep["total_prefixes"] == 3
    assert rep["high_or_critical_count"] == 2
    by_pfx = {r["prefix"]: r for r in rep["rows"]}
    assert by_pfx["203.0.113.0/24"]["risk_level"] == "CRITICAL"
    assert by_pfx["203.0.113.0/24"]["moas_detected"] is True
    assert by_pfx["192.0.2.0/24"]["risk_level"] == "HIGH"
    assert by_pfx["198.51.100.0/24"]["risk_level"] == "LOW"


def test_fwv174a_live_ripe_prefix_overview_http_200():
    res = fetch_ripe_prefix_overview("1.1.1.0/24")
    assert res["ok"] is True
    assert res["http_status"] == 200
    assert res["announced"] is True
    assert 13335 in res["asns"]


def test_fwv174b_bentoml_ray_serve_kserve_seldon():
    rep = audit_bentoml_ray_serve_kserve_seldon_ml_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv174c_opentofu_spacelift_env0_pulumi():
    rep = audit_opentofu_spacelift_env0_pulumi_iac_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv174d_nautobot_infrahub_phpipam_device42():
    rep = audit_nautobot_infrahub_phpipam_device42_ipam_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1
