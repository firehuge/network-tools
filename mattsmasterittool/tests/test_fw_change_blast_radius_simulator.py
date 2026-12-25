"""Unit tests for Pre-Change Firewall & Routing Blast-Radius Simulator."""
from __future__ import annotations

from app.p4.fw_change_blast_radius_simulator import (
    render_blast_radius_markdown,
    simulate_change_blast_radius,
)


def test_blast_radius_simulator_blocks_regression_and_approves_clean():
    risky = simulate_change_blast_radius(
        proposed_config="permit ip any any\ntelnet enable\nvalidation disable\n",
        current_config="deny ip any any\n",
    )
    assert risky["cab_decision"] == "block_change"
    assert risky["safe_to_deploy"] is False
    assert risky["critical_regressions"] == 2
    assert "BR-001" in render_blast_radius_markdown(risky)

    clean = simulate_change_blast_radius(
        proposed_config="set system syslog host siem.example.org\ncommit confirmed 10\n",
        current_config="",
    )
    assert clean["cab_decision"] == "approve"
    assert clean["safe_to_deploy"] is True
    assert clean["blast_radius_score"] == 0
