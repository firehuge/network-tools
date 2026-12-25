"""Tests for FWV90A-D (ERPS G.8032, PBR Next-Hop Integrity, Babel RFC 8966/8967, MVRP/GVRP 802.1Q)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_babel_rfc8966_hmac_mesh_routing_fw_auditor as babel_mod,
    fw_enterprise_erps_g8032_metro_ring_raps_spoof_fw_auditor as erps_mod,
    fw_enterprise_mvrp_gvrp_8021q_dynamic_vlan_hijack_fw_auditor as mvrp_mod,
    fw_enterprise_pbr_route_map_nexthop_redirect_fw_auditor as pbr_mod,
)


def _assert_pass_and_fail(mod, fail_name: str, fail_cidr: str) -> None:
    res_ok = mod.evaluate_posture({})
    assert res_ok["status"] == "ok"
    assert res_ok["audited_count"] == 1
    assert res_ok["passing_count"] == 1
    assert res_ok["average_score"] == 100.0
    assert res_ok["findings"][0]["failed_controls"] == []

    res_bad = mod.evaluate_posture({"items": [{"name": fail_name, "cidr": fail_cidr}]})
    assert res_bad["status"] == "ok"
    assert res_bad["failing_count"] == 1
    assert res_bad["average_score"] == 0.0
    assert len(res_bad["findings"][0]["failed_controls"]) == 5


def test_erps_g8032_metro_ring_raps_spoof_auditor():
    _assert_pass_and_fail(erps_mod, "open-raps-uni-01", "192.0.2.222/32")


def test_pbr_route_map_nexthop_redirect_auditor():
    _assert_pass_and_fail(pbr_mod, "failopen-pbr-01", "198.51.100.222/32")


def test_babel_rfc8966_hmac_mesh_routing_auditor():
    _assert_pass_and_fail(babel_mod, "unauth-babel-01", "203.0.113.222/32")


def test_mvrp_gvrp_8021q_dynamic_vlan_hijack_auditor():
    _assert_pass_and_fail(mvrp_mod, "open-mvrp-01", "192.0.2.223/32")


def test_openapi_registers_fwv90_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/erps-g8032-metro-ring-raps-spoof-sec/audit",
        "/api/v1/network/pbr-route-map-nexthop-redirect-sec/audit",
        "/api/v1/network/babel-rfc8966-hmac-mesh-routing-sec/audit",
        "/api/v1/network/mvrp-gvrp-8021q-dynamic-vlan-hijack-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
