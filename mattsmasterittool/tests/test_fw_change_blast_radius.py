"""Unit tests for Firewall & Network Pre-Change Blast-Radius & CAB Risk Gate."""
import pytest
from app.p4 import fw_change_blast_radius as CBR


def test_change_blast_radius_safe_and_critical_regression():
    good = CBR.audit_change_blast_radius(
        "# CHG-48210 approved-by netsec-cab\n"
        "# Rollback: commit-confirmed 10\n"
        "+ set rulebase security rules app-https from dmz to app-tier application ssl service https action allow log-setting siem\n"
    )
    assert good["vendor"] == "panos"
    assert good["change_safety_score"] == 100
    assert good["change_grade"] == "A"
    assert good["blast_radius_tier"] == "LOW"
    assert good["safe_for_cab_approval"] is True

    bad = CBR.audit_change_blast_radius(
        "- set rulebase security rules edge log-setting siem\n"
        "+ permit tcp any any eq 3389\n"
        "+ permit ip any any\n"
        "router bgp 65100\n"
    )
    assert bad["safe_for_cab_approval"] is False
    assert bad["change_safety_score"] == 0
    assert bad["blast_radius_tier"] == "CRITICAL"
    md = CBR.render_change_blast_radius_markdown(bad)
    assert "NIST CM-3/CM-4" in md
    assert "no_high_risk_perimeter_exposure_added" in md


def test_change_blast_radius_empty_raises():
    with pytest.raises(ValueError):
        CBR.audit_change_blast_radius(" ")
