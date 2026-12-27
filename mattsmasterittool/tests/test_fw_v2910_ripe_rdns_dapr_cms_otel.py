"""Tests for Firewall v2910 (FWV176A-FWV176D)."""
from __future__ import annotations

from app.p4.fw_enterprise_live_ripe_reverse_dns_ptr_egress_fw_auditor import (
    audit_ripe_reverse_dns_ptr_egress,
    fetch_ripe_reverse_dns,
)
from app.p4.fw_enterprise_dapr_3500_spinkube_krustlet_wasm_edge_fw_auditor import (
    audit_dapr_3500_spinkube_krustlet_wasm_edge_fw_sec,
)
from app.p4.fw_enterprise_directus_8055_strapi_payloadcms_pocketbase_fw_auditor import (
    audit_directus_8055_strapi_payloadcms_pocketbase_fw_sec,
)
from app.p4.fw_enterprise_signoz_3301_uptrace_hyperdx_victorialogs_otel_fw_auditor import (
    audit_signoz_3301_uptrace_hyperdx_victorialogs_otel_fw_sec,
)


def test_fwv176a_offline_missing_and_mismatched_ptr():
    rep = audit_ripe_reverse_dns_ptr_egress({})
    assert rep["total_endpoints"] == 3
    assert rep["high_or_critical_count"] == 1
    by_ip = {r["ip_address"]: r for r in rep["rows"]}
    assert by_ip["203.0.113.25"]["risk_level"] == "HIGH"
    assert by_ip["192.0.2.44"]["risk_level"] == "MEDIUM"
    assert by_ip["198.51.100.25"]["risk_level"] == "LOW"


def test_fwv176a_live_ripe_reverse_dns_http_200():
    res = fetch_ripe_reverse_dns("1.1.1.1")
    assert res["ok"] is True
    assert res["http_status"] == 200
    assert "one.one.one.one" in res["ptrs"]


def test_fwv176b_dapr_spinkube_krustlet_radius():
    rep = audit_dapr_3500_spinkube_krustlet_wasm_edge_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv176c_directus_strapi_payloadcms_pocketbase():
    rep = audit_directus_8055_strapi_payloadcms_pocketbase_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv176d_signoz_uptrace_hyperdx_victorialogs():
    rep = audit_signoz_3301_uptrace_hyperdx_victorialogs_otel_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1
