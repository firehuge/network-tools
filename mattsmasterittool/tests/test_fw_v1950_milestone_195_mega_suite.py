"""Tests for FWV88A-D (Milestone 19.5.0-beta.1 Mega-Suite): GRE/NVGRE, EIGRP RFC 7868, VTPv3/DTP, and LACP 802.1AX auditors."""

import json
import pathlib

from app.p4 import (
    fw_enterprise_eigrp_rfc7868_hmac_sha256_stub_sia_fw_auditor as eigrp_mod,
    fw_enterprise_gre_rfc2784_nvgre_rfc7637_tunnel_sec_fw_auditor as gre_mod,
    fw_enterprise_lacp_8021ax_pagp_link_agg_spoof_fw_auditor as lacp_mod,
    fw_enterprise_vtpv3_dtp_dynamic_trunk_hijack_fw_auditor as vtp_mod,
)


def _assert_pass_and_fail(mod, bad_name: str, bad_cidr: str) -> None:
    res_pass = mod.evaluate_posture()
    assert res_pass["status"] == "PASS"
    assert res_pass["score"] == 100
    assert res_pass["findings"] == []

    payload_key = next(
        k for k in ("gre_gateways", "eigrp_routers", "campus_switches", "lag_switches")
        if k in mod.evaluate_posture.__code__.co_consts
    )
    res_fail = mod.evaluate_posture(
        {payload_key: [{"name": bad_name, "platform": "lab-test", "cidr": bad_cidr}]}
    )
    assert res_fail["status"] == "FAIL"
    assert res_fail["score"] == 0
    assert res_fail["critical_findings"] == 2
    assert len(res_fail["findings"]) == 5


def test_gre_nvgre_unencrypted_tunnel_auditor():
    _assert_pass_and_fail(gre_mod, "raw-gre-01", "192.0.2.195/32")


def test_eigrp_rfc7868_hmac_stub_sia_auditor():
    _assert_pass_and_fail(eigrp_mod, "unauth-eigrp-01", "198.51.100.195/32")


def test_vtpv3_dtp_dynamic_trunk_hijack_auditor():
    _assert_pass_and_fail(vtp_mod, "dtp-desirable-01", "203.0.113.195/32")


def test_lacp_8021ax_pagp_link_agg_auditor():
    _assert_pass_and_fail(lacp_mod, "static-lag-01", "192.0.2.196/32")


def test_openapi_registers_fwv88_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/gre-nvgre-unencrypted-tunnel-sec/audit",
        "/api/v1/network/eigrp-rfc7868-hmac-stub-sia-sec/audit",
        "/api/v1/network/vtpv3-dtp-dynamic-trunk-hijack-sec/audit",
        "/api/v1/network/lacp-8021ax-pagp-link-agg-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
