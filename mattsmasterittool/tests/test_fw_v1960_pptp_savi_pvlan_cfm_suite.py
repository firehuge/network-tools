"""Tests for FWV89A-D (PPTP/MS-CHAPv2 Sunset, IPv6 SAVI RFC 7039, Private VLAN RFC 5517, IEEE 802.1ag CFM / Y.1731)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_cfm_8021ag_y1731_eth_oam_domain_fw_auditor as cfm_mod,
    fw_enterprise_ipv6_savi_rfc7039_fcfs_source_validation_fw_auditor as savi_mod,
    fw_enterprise_pptp_rfc2637_mschapv2_legacy_vpn_sunset_fw_auditor as pptp_mod,
    fw_enterprise_pvlan_rfc5517_isolated_port_leakage_fw_auditor as pvlan_mod,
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


def test_pptp_mschapv2_legacy_vpn_sunset_auditor():
    _assert_pass_and_fail(pptp_mod, "legacy-pptp-01", "192.0.2.211/32")


def test_ipv6_savi_fcfs_source_validation_auditor():
    _assert_pass_and_fail(savi_mod, "open-nd-sw-01", "2001:db8:89:1::/64")


def test_pvlan_rfc5517_isolated_port_leakage_auditor():
    _assert_pass_and_fail(pvlan_mod, "proxy-arp-dmz-01", "198.51.100.211/24")


def test_cfm_8021ag_y1731_eth_oam_domain_auditor():
    _assert_pass_and_fail(cfm_mod, "open-uni-cfm-01", "203.0.113.211/32")


def test_openapi_registers_fwv89_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/pptp-mschapv2-legacy-vpn-sunset-sec/audit",
        "/api/v1/network/ipv6-savi-fcfs-source-validation-sec/audit",
        "/api/v1/network/pvlan-rfc5517-isolated-port-leakage-sec/audit",
        "/api/v1/network/cfm-8021ag-y1731-eth-oam-domain-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
