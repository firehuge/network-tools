"""Tests for Firewall v2920 (FWV177A-FWV177D)."""
from __future__ import annotations

from app.p4.fw_enterprise_live_ripe_maxmind_geoip_geofence_fw_auditor import (
    audit_ripe_maxmind_geoip_geofence,
    fetch_ripe_maxmind_geoip,
)
from app.p4.fw_enterprise_inngest_hatchet_bullmq_triggerdev_jobq_fw_auditor import (
    audit_inngest_hatchet_bullmq_triggerdev_jobq_fw_sec,
)
from app.p4.fw_enterprise_supabase_hasura_postgrest_appwrite_baas_fw_auditor import (
    audit_supabase_hasura_postgrest_appwrite_baas_fw_sec,
)
from app.p4.fw_enterprise_kubevirt_harvester_talos_50000_omni_bm_fw_auditor import (
    audit_kubevirt_harvester_talos_50000_omni_bm_fw_sec,
)


def test_fwv177a_offline_sanctioned_and_out_of_policy():
    rep = audit_ripe_maxmind_geoip_geofence({})
    assert rep["total_endpoints"] == 3
    assert rep["high_or_critical_count"] == 2
    by_ip = {r["ip_address"]: r for r in rep["rows"]}
    assert by_ip["203.0.113.55"]["risk_level"] == "CRITICAL"
    assert by_ip["203.0.113.55"]["in_sanctioned_list"] is True
    assert by_ip["192.0.2.88"]["risk_level"] == "HIGH"
    assert by_ip["198.51.100.10"]["risk_level"] == "LOW"


def test_fwv177a_live_ripe_maxmind_geoip_http_200():
    res = fetch_ripe_maxmind_geoip("8.8.8.8")
    assert res["ok"] is True
    assert res["http_status"] == 200
    assert res["country"] == "US"


def test_fwv177b_inngest_hatchet_bullmq_triggerdev():
    rep = audit_inngest_hatchet_bullmq_triggerdev_jobq_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv177c_supabase_hasura_postgrest_appwrite():
    rep = audit_supabase_hasura_postgrest_appwrite_baas_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv177d_kubevirt_harvester_talos_omni():
    rep = audit_kubevirt_harvester_talos_50000_omni_bm_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1
