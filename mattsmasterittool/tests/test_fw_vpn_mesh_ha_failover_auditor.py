"""Unit tests for Multi-Site VPN Mesh & HA Failover Resilience Auditor."""
from __future__ import annotations

from app.p4.fw_vpn_mesh_ha_failover_auditor import (
    audit_vpn_mesh_ha_failover,
    render_vpn_ha_resilience_markdown,
)


def test_vpn_mesh_ha_failover_flags_spof_and_healthy():
    bad = audit_vpn_mesh_ha_failover([
        {
            "name": "hq-to-dr",
            "peer": "192.0.2.10",
            "redundancy_mode": "single",
            "ike_version": "ikev1",
            "dpd_enabled": False,
            "pfs_group": 5,
            "failover_tested_days": 200,
            "status": "down",
        }
    ])
    assert bad["mesh_resilient"] is False
    assert bad["spof_tunnels"] == 1
    assert bad["legacy_crypto_tunnels"] == 1
    assert bad["untested_failover_tunnels"] == 1
    assert "hq-to-dr" in render_vpn_ha_resilience_markdown(bad)

    good = audit_vpn_mesh_ha_failover([
        {
            "name": "hq-to-aws",
            "peer": "198.51.100.5",
            "redundancy_mode": "active-active-ecmp",
            "ike_version": "ikev2",
            "dpd_enabled": True,
            "pfs_group": 20,
            "failover_tested_days": 14,
            "status": "up",
        }
    ])
    assert good["mesh_resilient"] is True
    assert good["resilience_score"] == 100
