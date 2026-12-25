"""Unit tests for East-West Microsegmentation & Zero-Trust Policy Auditor."""
import pytest
from app.p4 import fw_microseg_east_west as MS


def test_microseg_hardened_and_flat_monitor_only():
    good = MS.audit_microseg_east_west(
        "# VMware NSX DFW Policy\n"
        "enforcement_mode full\n"
        "rule app-to-db: source security-tag app-tier destination db-tier port 5432 action allow\n"
        "rule block-lateral: deny tcp 445 3389 5985 5986; allow bastion jump-host\n"
        "default_rule drop\n"
        "log_drop true syslog siem\n"
    )
    assert good["vendor"] == "vmware_nsx"
    assert good["microseg_score"] == 100
    assert good["microseg_grade"] == "A"
    assert good["zero_trust_ew_ready"] is True

    bad = MS.audit_microseg_east_west(
        "# Illumio PCE flat visibility-only policy\n"
        "enforcement_mode visibility_only\n"
        "permit ip any any\n"
    )
    assert bad["vendor"] == "illumio"
    assert bad["zero_trust_ew_ready"] is False
    assert bad["microseg_score"] == 0
    assert bad["microseg_grade"] == "F"
    md = MS.render_microseg_east_west_markdown(bad)
    assert "NIST SP 800-207" in md
    assert "east_west_default_deny_baseline" in md


def test_microseg_empty_raises():
    with pytest.raises(ValueError):
        MS.audit_microseg_east_west("")
