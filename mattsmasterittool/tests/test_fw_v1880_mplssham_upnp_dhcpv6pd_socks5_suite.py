"""Tests for MMIT v18.8.0-beta.1 Firewall & Network Security Suite (FWV82A-FWV82D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_mpls_l3vpn_ospf_sham_link_soo_rfc4577_fw_auditor as sham_mod,
    fw_enterprise_upnp_igd_nat_pmp_pcp_rfc6887_pinhole_fw_auditor as upnp_mod,
    fw_enterprise_dhcpv6_pd_rfc8415_ndp_proxy_slaac_fw_auditor as dhcpv6_mod,
    fw_enterprise_socks5_rfc1928_http_connect_proxy_fw_auditor as socks_mod,
)


def _assert_pass_and_fail(mod, name: str, cidr: str):
    ok = mod.evaluate_targets(None)
    assert ok["average_score"] == 100
    assert ok["overall_grade"] == "A"
    assert ok["overall_status"] == "PASS"
    assert ok["critical_findings"] == 0
    assert ok["high_findings"] == 0

    bad = mod.evaluate_targets([{"name": name, "platform": "test-lab", "cidr": cidr}])
    assert bad["average_score"] == 0
    assert bad["overall_grade"] == "F"
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["high_findings"] == 2
    assert len(bad["rows"][0]["findings"]) == 5

    md = mod.render_markdown(bad)
    assert f"## Findings: {name}" in md
    assert "**[CRITICAL]**" in md


def test_mpls_l3vpn_sham_link_soo_auditor():
    _assert_pass_and_fail(sham_mod, "unauth-sham-01", "192.0.2.225/32")


def test_upnp_natpmp_pcp_pinhole_auditor():
    _assert_pass_and_fail(upnp_mod, "open-upnp-01", "198.51.100.226/32")


def test_dhcpv6_pd_ndp_proxy_slaac_auditor():
    _assert_pass_and_fail(dhcpv6_mod, "rogue-ra-01", "2001:db8:48::/48")


def test_socks5_http_connect_proxy_auditor():
    _assert_pass_and_fail(socks_mod, "open-socks5-01", "203.0.113.228/32")


def test_openapi_registers_fwv82_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/mpls-l3vpn-sham-link-soo-sec/audit",
        "/api/v1/network/upnp-natpmp-pcp-pinhole-sec/audit",
        "/api/v1/network/dhcpv6-pd-ndp-proxy-slaac-sec/audit",
        "/api/v1/network/socks5-http-connect-proxy-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
