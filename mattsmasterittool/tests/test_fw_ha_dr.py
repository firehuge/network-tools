"""Unit tests for Multi-Vendor Firewall HA, Failover & DR Readiness Auditor."""
from app.p4 import fw_ha_dr as H


def test_ha_dr_hardened_and_standalone():
    good = H.audit_ha_dr_readiness(
        "set deviceconfig high-availability enabled yes\n"
        "set deviceconfig high-availability interface ha1 encryption enabled\n"
        "set deviceconfig high-availability interface ha1-backup ip-address 192.0.2.2\n"
        "set deviceconfig high-availability group state-synchronization enabled yes\n"
        "set deviceconfig high-availability group monitoring link-monitoring enabled yes"
    )
    assert good["vendor"] == "panos" and good["ha_score"] == 100 and good["ha_failover_ready"] is True

    bad = H.audit_ha_dr_readiness("config system global\n set hostname standalone-fw\nend")
    assert bad["ha_detected"] is False and bad["ha_failover_ready"] is False and bad["ha_score"] < 40
    md = H.render_ha_dr_markdown(bad)
    assert "NIST SP 800-34" in md and "ha_cluster_configured" in md
