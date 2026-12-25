"""Unit tests for DNS Firewall RPZ & Tunneling Defense Auditor."""
from __future__ import annotations

from app.p4.fw_dns_rpz_tunneling_defense import (
    audit_dns_rpz_tunneling_defense,
    render_dns_rpz_markdown,
)


def test_dns_rpz_tunneling_defense_hardened_and_weak():
    hardened = """
    response-policy { zone "rpz.malware.example.com"; }
    dga-detect dns-tunnel block-nrd
    rate-limit { responses-per-second 10; }
    dnstap rpz-log syslog siem
    """
    res_good = audit_dns_rpz_tunneling_defense(hardened)
    assert res_good["score"] == 100
    assert res_good["dns_rpz_hardened"] is True
    assert res_good["vendor_detected"] == "bind_infoblox_rpz"

    weak = """
    allow-recursion { any; }
    direct-dns-egress allow
    """
    res_bad = audit_dns_rpz_tunneling_defense(weak)
    assert res_bad["score"] < 40
    assert {"DRPZ-001", "DRPZ-002", "DRPZ-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "DRPZ-001" in render_dns_rpz_markdown(res_bad)
