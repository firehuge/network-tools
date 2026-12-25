"""Unit tests for BGP FlowSpec, RTBH & Volumetric DDoS Scrubbing Auditor."""
from __future__ import annotations

from app.p4.fw_bgp_flowspec_rtbh_ddos_scrubbing import (
    audit_bgp_flowspec_rtbh_ddos,
    render_bgp_flowspec_markdown,
)


def test_bgp_flowspec_rtbh_ddos_hardened_and_weak():
    hardened = """
    ios-xr address-family ipv4 flowspec
    maximum-prefix 2000
    65535:666 rtbh scrubbing-center
    urpf bcp38
    ipfix anomaly-detector
    syslog siem
    """
    res_good = audit_bgp_flowspec_rtbh_ddos(hardened)
    assert res_good["score"] == 100
    assert res_good["ddos_edge_hardened"] is True
    assert res_good["vendor_detected"] == "cisco_ios_xr"

    weak = """
    validation disable
    accept-any-flowspec
    """
    res_bad = audit_bgp_flowspec_rtbh_ddos(weak)
    assert res_bad["score"] < 40
    assert {"DDOS-001", "DDOS-002", "DDOS-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "DDOS-001" in render_bgp_flowspec_markdown(res_bad)
