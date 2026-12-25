"""Tests for FWV93A-D (mLDP RFC 6388, BGP-LU RFC 8277 Option-C, BGP MVPN RFC 6514, MPLS 6PE/6VPE RFC 4659)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_bgp_lu_rfc8277_interas_optionc_label_fw_auditor as bgplu_mod,
    fw_enterprise_bgp_mvpn_rfc6514_pmsi_tenant_leak_fw_auditor as mvpn_mod,
    fw_enterprise_mldp_rfc6388_p2mp_lsp_hijack_fw_auditor as mldp_mod,
    fw_enterprise_mpls_6pe_6vpe_rfc4659_rt_isolation_fw_auditor as vpe6_mod,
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


def test_mldp_rfc6388_p2mp_lsp_hijack_auditor():
    _assert_pass_and_fail(mldp_mod, "unauth-mldp-01", "192.0.2.251/32")


def test_bgp_lu_rfc8277_interas_optionc_label_auditor():
    _assert_pass_and_fail(bgplu_mod, "unfiltered-asbr-01", "198.51.100.251/32")


def test_bgp_mvpn_rfc6514_pmsi_tenant_leak_auditor():
    _assert_pass_and_fail(mvpn_mod, "leaky-mvpn-01", "203.0.113.251/32")


def test_mpls_6pe_6vpe_rfc4659_rt_isolation_auditor():
    _assert_pass_and_fail(vpe6_mod, "leaky-6vpe-01", "2001:db8:93:1::/48")


def test_openapi_registers_fwv93_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/mldp-rfc6388-p2mp-lsp-hijack-sec/audit",
        "/api/v1/network/bgp-lu-rfc8277-interas-optionc-label-sec/audit",
        "/api/v1/network/bgp-mvpn-rfc6514-pmsi-tenant-leak-sec/audit",
        "/api/v1/network/mpls-6pe-6vpe-rfc4659-rt-isolation-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
