"""Unit tests for Firewall Rulebase & NAT Policy Optimization Engine."""
from __future__ import annotations

from app.p4.fw_nat_policy_optimization_engine import (
    analyze_policy_optimization,
    render_policy_optimization_markdown,
)


def test_policy_optimization_detects_expired_duplicate_stale():
    res = analyze_policy_optimization([
        {"id": "R-10", "src": "corp", "dst": "app", "port": "443", "action": "allow", "hit_count": 5000, "days_since_hit": 1, "has_ticket_comment": True, "expired": False},
        {"id": "R-11", "src": "corp", "dst": "app", "port": "443", "action": "allow", "hit_count": 0, "days_since_hit": 180, "has_ticket_comment": False, "expired": True},
    ])
    assert res["expired_temp_rules"] == 1
    assert res["duplicate_shadowed_rules"] == 1
    assert res["unused_stale_rules"] == 1
    assert res["undocumented_rules"] == 1
    assert "R-11" in render_policy_optimization_markdown(res)
