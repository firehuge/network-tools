"""Tests for MMIT Firewall v2830 suite (FWV170A-FWV170D)."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_live_ripe_announced_prefixes_bgp_hijack_fw_auditor as fw170a,
    fw_enterprise_foundationdb_4500_garage_s3_3903_rustfs_quorum_fw_auditor as fw170b,
    fw_enterprise_velero_longhorn_rook_ceph_openebs_csi_fw_auditor as fw170c,
    fw_enterprise_wazuh_1515_falco_2801_tetragon_tracee_ebpf_fw_auditor as fw170d,
)


def _client_for(mod) -> TestClient:
    app = FastAPI()
    mod.register(app)
    return TestClient(app)


def test_fw170a_offline_and_ui_and_markdown():
    rep = fw170a.evaluate_live_ripe_announced_prefixes({})
    assert rep["summary"]["total_asns"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"

    client = _client_for(fw170a)
    r_ui = client.get(fw170a.ROUTE_BASE)
    assert r_ui.status_code == 200
    assert 'scope="col"' in r_ui.text
    r_md = client.get(f"{fw170a.ROUTE_BASE}/report.md")
    assert r_md.status_code == 200
    assert "# Live RIPE Stat Announced Prefixes" in r_md.text


def test_fw170a_live_ripe_stat_announced_prefixes():
    res = fw170a.query_live_ripe_announced_prefixes("AS13335")
    if res["status"] == 200:
        assert res["ok"] is True
        assert res["prefix_count"] >= 100
    rep = fw170a.evaluate_live_ripe_announced_prefixes(
        {"live_lookup": True, "asns": [{"asn": "AS13335", "max_prefix_limit": 10000, "strict_prefix_list": True, "more_specific_guard": True}]}
    )
    assert rep["summary"]["total_asns"] == 1
    if rep["rows"][0]["live_http_status"] == 200:
        assert rep["rows"][0]["observed_prefixes"] >= 100


def test_fw170b_foundationdb_garage_rustfs():
    rep = fw170b.evaluate_foundationdb_garage_rustfs_quorum_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"
    client = _client_for(fw170b)
    assert client.get(fw170b.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw170b.ROUTE_BASE}/report.md").status_code == 200


def test_fw170c_velero_longhorn_rookceph_openebs():
    rep = fw170c.evaluate_velero_longhorn_rookceph_openebs_csi_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"
    client = _client_for(fw170c)
    assert client.get(fw170c.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw170c.ROUTE_BASE}/report.md").status_code == 200


def test_fw170d_wazuh_falco_tetragon_tracee():
    rep = fw170d.evaluate_wazuh_falco_tetragon_tracee_ebpf_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"
    client = _client_for(fw170d)
    assert client.get(fw170d.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw170d.ROUTE_BASE}/report.md").status_code == 200
