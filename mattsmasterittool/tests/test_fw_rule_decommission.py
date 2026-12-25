"""Unit tests for Firewall Rule Hit-Count & Stale-Policy Decommission Auditor."""
import pytest
from app.p4 import fw_rule_decommission as RD


def test_rule_decommission_clean_and_stale_policy():
    good = RD.audit_rule_decommission(
        "set rulebase security rules app-https from trust to dmz source 192.0.2.10 destination 198.51.100.20 "
        "application ssl action allow description CHG10482-owner-netops log-setting siem review-date 2026-12-01 hit-count 48210\n"
    )
    assert good["vendor"] == "paloalto_panos"
    assert good["lifecycle_score"] == 100
    assert good["lifecycle_grade"] == "A"
    assert good["pci_recert_ready"] is True
    assert good["zero_hit_count"] == 0

    bad = RD.audit_rule_decommission(
        "set rulebase security rules temp-rule-legacy source any destination any action allow hit-count 0 disabled yes\n"
    )
    assert bad["pci_recert_ready"] is False
    assert bad["zero_hit_count"] == 1
    assert bad["lifecycle_score"] == 0
    assert bad["lifecycle_grade"] == "F"
    md = RD.render_rule_decommission_markdown(bad)
    assert "PCI-DSS 4.0 Req 1.2.7" in md
    assert "zero_hit_stale_rules_decommissioned" in md


def test_rule_decommission_empty_raises():
    with pytest.raises(ValueError):
        RD.audit_rule_decommission(" ")
