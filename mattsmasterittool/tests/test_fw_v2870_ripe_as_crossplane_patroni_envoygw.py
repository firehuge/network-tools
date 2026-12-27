"""Tests for Firewall v2870 (FWV172A-FWV172D)."""
from __future__ import annotations

from app.p4.fw_enterprise_live_ripe_as_overview_rir_alloc_fw_auditor import (
    audit_ripe_as_overview_rir_alloc,
    fetch_ripe_as_overview,
)
from app.p4.fw_enterprise_crossplane_kargo_rancher_fleet_keptn_fw_auditor import (
    audit_crossplane_kargo_rancher_fleet_keptn_fw_sec,
)
from app.p4.fw_enterprise_clickhouse_keeper_patroni_pgbouncer_odyssey_fw_auditor import (
    audit_clickhouse_keeper_patroni_pgbouncer_odyssey_fw_sec,
)
from app.p4.fw_enterprise_envoy_gw_kgateway_higress_emissary_xds_fw_auditor import (
    audit_envoy_gw_kgateway_higress_emissary_xds_fw_sec,
)


def test_fwv172a_offline_bogon_and_valid_asn():
    rep = audit_ripe_as_overview_rir_alloc({})
    assert rep["total_peers"] == 3
    assert rep["high_or_critical_count"] >= 1
    by_asn = {r["asn"]: r for r in rep["rows"]}
    assert by_asn["AS65001"]["risk_level"] == "CRITICAL"
    assert by_asn["AS65001"]["is_bogon_or_private"] is True
    assert by_asn["AS13335"]["risk_level"] == "LOW"


def test_fwv172a_live_ripe_as_overview_http_200():
    res = fetch_ripe_as_overview("AS13335")
    assert res["ok"] is True
    assert res["http_status"] == 200
    assert res["announced"] is True
    assert "CLOUDFLARE" in res["holder"].upper()


def test_fwv172b_crossplane_kargo_fleet_keptn():
    rep = audit_crossplane_kargo_rancher_fleet_keptn_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv172c_clickhouse_keeper_patroni_pgbouncer_odyssey():
    rep = audit_clickhouse_keeper_patroni_pgbouncer_odyssey_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv172d_envoy_gw_kgateway_higress_emissary():
    rep = audit_envoy_gw_kgateway_higress_emissary_xds_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1
