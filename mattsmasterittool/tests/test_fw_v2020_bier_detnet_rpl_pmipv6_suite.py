"""Tests for FWV94A-D (BIER RFC 8279, DetNet RFC 8655 / TSN, RPL RFC 6550 6LoWPAN, PMIPv6 RFC 5213)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_bier_rfc8279_bitstring_multicast_spoof_fw_auditor as bier_mod,
    fw_enterprise_detnet_rfc8655_tsn_preof_injection_fw_auditor as detnet_mod,
    fw_enterprise_pmipv6_rfc5213_mag_lma_ipsec_binding_fw_auditor as pmip_mod,
    fw_enterprise_rpl_rfc6550_6lowpan_dodag_rank_auth_fw_auditor as rpl_mod,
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


def test_bier_rfc8279_bitstring_multicast_auditor():
    _assert_pass_and_fail(bier_mod, "open-bier-01", "192.0.2.253/32")


def test_detnet_rfc8655_tsn_preof_injection_auditor():
    _assert_pass_and_fail(detnet_mod, "unpoliced-tsn-01", "198.51.100.253/32")


def test_rpl_rfc6550_6lowpan_dodag_rank_auditor():
    _assert_pass_and_fail(rpl_mod, "unauth-rpl-01", "2001:db8:94:1::/64")


def test_pmipv6_rfc5213_mag_lma_ipsec_auditor():
    _assert_pass_and_fail(pmip_mod, "cleartext-pmip-01", "203.0.113.253/32")


def test_openapi_registers_fwv94_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/bier-rfc8279-bitstring-multicast-sec/audit",
        "/api/v1/network/detnet-rfc8655-tsn-preof-injection-sec/audit",
        "/api/v1/network/rpl-rfc6550-6lowpan-dodag-rank-sec/audit",
        "/api/v1/network/pmipv6-rfc5213-mag-lma-ipsec-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
