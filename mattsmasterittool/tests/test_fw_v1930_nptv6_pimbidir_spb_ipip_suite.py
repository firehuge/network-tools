"""Tests for FWV86A-D: NPTv6 RFC 6296, BIDIR-PIM RFC 5015, SPB 802.1aq/TRILL RFC 6325, and IP-in-IP/6in4 Tunnel Block auditors."""

import json
import pathlib

from app.p4 import (
    fw_enterprise_ipip_rfc2003_6in4_rfc4213_tunnel_block_fw_auditor as ipip_mod,
    fw_enterprise_nptv6_rfc6296_ula_prefix_translation_fw_auditor as nptv6_mod,
    fw_enterprise_pim_bidir_rfc5015_df_election_rpa_fw_auditor as pim_mod,
    fw_enterprise_spb_8021aq_trill_rfc6325_fabric_isis_fw_auditor as spb_mod,
)


def _assert_pass_and_fail(mod, bad_name: str, bad_cidr: str) -> None:
    res_pass = mod.evaluate_posture()
    assert res_pass["status"] == "PASS"
    assert res_pass["score"] == 100
    assert res_pass["findings"] == []

    payload_key = next(
        k for k in ("nptv6_gateways", "bidir_routers", "fabric_bridges", "edge_firewalls")
        if k in mod.evaluate_posture.__code__.co_consts
    )
    res_fail = mod.evaluate_posture(
        {payload_key: [{"name": bad_name, "platform": "lab-test", "cidr": bad_cidr}]}
    )
    assert res_fail["status"] == "FAIL"
    assert res_fail["score"] == 0
    assert res_fail["critical_findings"] == 2
    assert len(res_fail["findings"]) == 5


def test_nptv6_ula_prefix_translation_auditor():
    _assert_pass_and_fail(nptv6_mod, "stateless-nptv6-01", "2001:db8:6296::/48")


def test_pim_bidir_df_election_rpa_auditor():
    _assert_pass_and_fail(pim_mod, "unauth-bidir-01", "192.0.2.254/32")


def test_spb_8021aq_trill_fabric_isis_auditor():
    _assert_pass_and_fail(spb_mod, "unauth-spb-01", "198.51.100.254/32")


def test_ipip_rfc2003_6in4_tunnel_block_auditor():
    _assert_pass_and_fail(ipip_mod, "open-proto41-01", "203.0.113.254/32")


def test_openapi_registers_fwv86_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/nptv6-ula-prefix-translation-sec/audit",
        "/api/v1/network/pim-bidir-df-election-rpa-sec/audit",
        "/api/v1/network/spb-8021aq-trill-fabric-isis-sec/audit",
        "/api/v1/network/ipip-rfc2003-6in4-tunnel-block-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
