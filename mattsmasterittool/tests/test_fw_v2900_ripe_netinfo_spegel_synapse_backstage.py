"""Tests for Firewall v2900 (FWV175A-FWV175D)."""
from __future__ import annotations

from app.p4.fw_enterprise_live_ripe_network_info_egress_ip_fw_auditor import (
    audit_ripe_network_info_egress_ip,
    fetch_ripe_network_info,
)
from app.p4.fw_enterprise_zot_spegel_trow_distribution_oci_mirror_fw_auditor import (
    audit_zot_spegel_trow_distribution_oci_mirror_fw_sec,
)
from app.p4.fw_enterprise_synapse_8448_mattermost_rocketchat_fed_fw_auditor import (
    audit_synapse_8448_mattermost_rocketchat_fed_fw_sec,
)
from app.p4.fw_enterprise_backstage_7007_opslevel_port_cortex_idp_fw_auditor import (
    audit_backstage_7007_opslevel_port_cortex_idp_fw_sec,
)


def test_fwv175a_offline_asn_drift_and_unrouted():
    rep = audit_ripe_network_info_egress_ip({})
    assert rep["total_endpoints"] == 3
    assert rep["high_or_critical_count"] == 2
    by_ip = {r["ip_address"]: r for r in rep["rows"]}
    assert by_ip["203.0.113.20"]["risk_level"] == "CRITICAL"
    assert by_ip["192.0.2.30"]["risk_level"] == "HIGH"
    assert by_ip["198.51.100.10"]["risk_level"] == "LOW"


def test_fwv175a_live_ripe_network_info_http_200():
    res = fetch_ripe_network_info("1.1.1.1")
    assert res["ok"] is True
    assert res["http_status"] == 200
    assert "13335" in res["asns"]
    assert res["prefix"] == "1.1.1.0/24"


def test_fwv175b_zot_spegel_trow_distribution():
    rep = audit_zot_spegel_trow_distribution_oci_mirror_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv175c_synapse_mattermost_rocketchat_element():
    rep = audit_synapse_8448_mattermost_rocketchat_fed_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv175d_backstage_opslevel_port_cortex():
    rep = audit_backstage_7007_opslevel_port_cortex_idp_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1
