"""Unit tests for Firewall NAT Pool & Session-Table DoS Auditor."""
from __future__ import annotations

from app.p4.fw_nat_pool_session_dos_security import (
    audit_nat_pool_session_dos,
    render_nat_session_dos_markdown,
)


def test_nat_pool_session_dos_hardened_and_weak():
    hardened = """
    dos-protection max-sessions-per-ip 2000
    aggressive-aging syn-cookie
    session-timeout tcp 3600 udp 60
    nat-oversubscription syslog siem
    """
    res_good = audit_nat_pool_session_dos(hardened)
    assert res_good["score"] == 100
    assert res_good["session_dos_hardened"] is True
    assert res_good["vendor_detected"] == "paloalto_panos"

    weak = """
    port-randomization disable
    sequential-port
    """
    res_bad = audit_nat_pool_session_dos(weak)
    assert res_bad["score"] < 40
    assert {"NDOS-001", "NDOS-002", "NDOS-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "NDOS-001" in render_nat_session_dos_markdown(res_bad)
