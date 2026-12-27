"""Tests for MMIT Firewall v2840 suite (FWV171A-FWV171D)."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_live_ripe_looking_glass_bgp_consistency_fw_auditor as fw171a,
    fw_enterprise_apollo_router_4000_connectrpc_graphql_fed_fw_auditor as fw171b,
    fw_enterprise_starrocks_9030_doris_duckdb_flight_lakehouse_fw_auditor as fw171c,
    fw_enterprise_firezone_netmaker_wg_easy_51821_mesh_ctrl_fw_auditor as fw171d,
)


def _client_for(mod) -> TestClient:
    app = FastAPI()
    mod.register(app)
    return TestClient(app)


def test_fw171a_offline_and_ui_and_markdown():
    rep = fw171a.evaluate_live_ripe_looking_glass({})
    assert rep["summary"]["total_prefixes"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"

    client = _client_for(fw171a)
    r_ui = client.get(fw171a.ROUTE_BASE)
    assert r_ui.status_code == 200
    assert 'scope="col"' in r_ui.text
    r_md = client.get(f"{fw171a.ROUTE_BASE}/report.md")
    assert r_md.status_code == 200
    assert "# Live RIPE Stat BGP Looking Glass" in r_md.text


def test_fw171a_live_ripe_looking_glass():
    res = fw171a.query_live_ripe_looking_glass("1.1.1.0/24")
    if res["status"] == 200:
        assert res["ok"] is True
        assert res["rrc_count"] >= 10
    rep = fw171a.evaluate_live_ripe_looking_glass({"live_lookup": True, "prefixes": [{"prefix": "8.8.8.0/24"}]})
    assert rep["summary"]["total_prefixes"] == 1
    if rep["rows"][0]["live_http_status"] == 200:
        assert rep["rows"][0]["rrc_count"] >= 10


def test_fw171b_apollo_connectrpc_graphql():
    rep = fw171b.evaluate_apollo_connectrpc_graphql_fed_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"
    client = _client_for(fw171b)
    assert client.get(fw171b.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw171b.ROUTE_BASE}/report.md").status_code == 200


def test_fw171c_starrocks_doris_duckdb():
    rep = fw171c.evaluate_starrocks_doris_duckdb_lakehouse_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"
    client = _client_for(fw171c)
    assert client.get(fw171c.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw171c.ROUTE_BASE}/report.md").status_code == 200


def test_fw171d_firezone_netmaker_wgeasy():
    rep = fw171d.evaluate_firezone_netmaker_wgeasy_mesh_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"
    client = _client_for(fw171d)
    assert client.get(fw171d.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw171d.ROUTE_BASE}/report.md").status_code == 200
