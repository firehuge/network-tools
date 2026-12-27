"""Tests for Firewall v2880 (FWV173A-FWV173D)."""
from __future__ import annotations

from app.p4.fw_enterprise_live_ripe_abuse_contact_perimeter_fw_auditor import (
    audit_ripe_abuse_contact_perimeter,
    fetch_ripe_abuse_contact,
)
from app.p4.fw_enterprise_centrifugo_soketi_mercure_leafnode_pubsub_fw_auditor import (
    audit_centrifugo_soketi_mercure_leafnode_pubsub_fw_sec,
)
from app.p4.fw_enterprise_libsql_vitess_vtgate_neon_litestream_sql_fw_auditor import (
    audit_libsql_vitess_vtgate_neon_litestream_sql_fw_sec,
)
from app.p4.fw_enterprise_calico_typha_antrea_ovn_central_6641_cni_fw_auditor import (
    audit_calico_typha_antrea_ovn_central_6641_cni_fw_sec,
)


def test_fwv173a_offline_missing_abuse_contact():
    rep = audit_ripe_abuse_contact_perimeter({})
    assert rep["total_resources"] == 3
    assert rep["high_or_critical_count"] == 1
    by_res = {r["resource"]: r for r in rep["rows"]}
    assert by_res["203.0.113.0/24"]["risk_level"] == "HIGH"
    assert by_res["198.51.100.0/24"]["risk_level"] == "LOW"


def test_fwv173a_live_ripe_abuse_contact_http_200():
    res = fetch_ripe_abuse_contact("1.1.1.0/24")
    assert res["ok"] is True
    assert res["http_status"] == 200
    assert len(res["abuse_contacts"]) >= 1


def test_fwv173b_centrifugo_soketi_mercure_leafnode():
    rep = audit_centrifugo_soketi_mercure_leafnode_pubsub_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv173c_libsql_vtgate_neon_litestream():
    rep = audit_libsql_vitess_vtgate_neon_litestream_sql_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1


def test_fwv173d_calico_typha_antrea_ovn_central():
    rep = audit_calico_typha_antrea_ovn_central_6641_cni_fw_sec({})
    assert rep["total_targets"] == 4
    assert rep["high_or_critical_count"] >= 1
