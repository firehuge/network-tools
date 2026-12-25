"""Unit tests for SD-Branch & SASE Local-Breakout Split-Tunnel Security Auditor."""
import pytest
from app.p4 import fw_split_tunnel_local_breakout as ST


def test_split_tunnel_hardened_and_weak():
    hardened = (
        "globalprotect prisma split-tunnel-saas-only verified-saas-fqdn\n"
        "no-direct-access-to-local-network host-firewall-required\n"
        "tenant-restriction casb-inline dlp-breakout\n"
        "split-dns-internal dns-leak-protect\n"
        "always-on kill-switch fail-closed\n"
        "syslog siem breakout-log\n"
    )
    res = ST.audit_split_tunnel_local_breakout(hardened)
    assert res["vendor"] == "palo_alto_prisma_gp"
    assert res["split_tunnel_score"] == 100
    assert res["split_tunnel_grade"] == "A"
    assert res["tic3_breakout_ready"] is True
    md = ST.render_split_tunnel_markdown(res)
    assert "SD-Branch & SASE Local-Breakout Split-Tunnel Security Audit" in md

    weak = "globalprotect split-tunnel-all bypass-all-internet\n"
    bad = ST.audit_split_tunnel_local_breakout(weak)
    assert bad["split_tunnel_score"] < 40
    assert bad["tic3_breakout_ready"] is False


def test_split_tunnel_empty_raises():
    with pytest.raises(ValueError):
        ST.audit_split_tunnel_local_breakout("")
