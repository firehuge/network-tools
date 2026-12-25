"""Tests for FWV92A-D Milestone 20.0 mega suite (MPLS-TP G.8113.1, AMT/Mtrace2, DLEP RFC 8175, GMPLS LMP RFC 4204)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_amt_rfc7450_mtrace2_multicast_leak_fw_auditor as amt_mod,
    fw_enterprise_dlep_rfc8175_radio_modem_tls_auth_fw_auditor as dlep_mod,
    fw_enterprise_gmpls_lmp_rfc4204_optical_ctrl_ipsec_fw_auditor as lmp_mod,
    fw_enterprise_mpls_tp_rfc5960_g8113_oam_gach_fw_auditor as mplstp_mod,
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


def test_mpls_tp_g8113_oam_gach_auditor():
    _assert_pass_and_fail(mplstp_mod, "open-gal-uni-01", "192.0.2.242/32")


def test_amt_rfc7450_mtrace2_multicast_leak_auditor():
    _assert_pass_and_fail(amt_mod, "open-amt-relay-01", "198.51.100.242/32")


def test_dlep_rfc8175_radio_modem_tls_auth_auditor():
    _assert_pass_and_fail(dlep_mod, "cleartext-dlep-01", "203.0.113.242/32")


def test_gmpls_lmp_rfc4204_optical_ctrl_ipsec_auditor():
    _assert_pass_and_fail(lmp_mod, "unauth-lmp-01", "192.0.2.243/32")


def test_openapi_registers_fwv92_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/mpls-tp-g8113-oam-gach-sec/audit",
        "/api/v1/network/amt-rfc7450-mtrace2-multicast-leak-sec/audit",
        "/api/v1/network/dlep-rfc8175-radio-modem-tls-auth-sec/audit",
        "/api/v1/network/gmpls-lmp-rfc4204-optical-ctrl-ipsec-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
