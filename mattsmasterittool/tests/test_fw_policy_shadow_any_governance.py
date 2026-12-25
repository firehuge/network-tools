"""Unit tests for Firewall Policy Shadowing & Rule-Review Governance Auditor."""
from __future__ import annotations

from app.p4.fw_policy_shadow_any_governance import (
    audit_policy_shadow_any_governance,
    render_policy_governance_markdown,
)


def test_policy_shadow_any_governance_hardened_and_weak():
    hardened = """
    set rulebase security rules ALLOW-APP-443 source 192.0.2.0/24 destination 198.51.100.10 application ssl log-end yes
    # CHG0045123 owner netsec review-cycle semi-annual-review schedule Q4-2026
    set rulebase security rules interzone-default action deny log-end yes
    """
    res_good = audit_policy_shadow_any_governance(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["policy_governed"] is True
    assert res_good["vendor_detected"] == "paloalto_panos"
    assert res_good["findings_count"] == 0

    weak = """
    access-list OUTSIDE extended permit ip any any
    logtraffic disable
    shadowed-rule zero-hit-180d
    """
    res_bad = audit_policy_shadow_any_governance(weak)
    assert res_bad["score"] < 40
    assert res_bad["policy_governed"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"POLG-001", "POLG-002", "POLG-003", "POLG-006"} <= ids

    md = render_policy_governance_markdown(res_bad)
    assert "Firewall Policy Any-Any Exposure" in md
    assert "POLG-001" in md
