"""Tests for Historic Milestone 150th Firewall Suite FWV150A-FWV150D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_redis_6379_mongo_27017_elastic_9200_nosql_fw_auditor as FWV150A,
    fw_enterprise_docker_2375_kubelet_10250_container_rt_fw_auditor as FWV150B,
    fw_enterprise_oauth2_rfc9207_iss_mixup_oidc_nonce_waf_auditor as FWV150C,
    fw_enterprise_http_webhook_hmac_replay_window_edge_gw_auditor as FWV150D,
)


def test_fwv150_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_redis_6379_mongo_27017_elastic_9200_nosql_fw_auditor",
        "fw_enterprise_docker_2375_kubelet_10250_container_rt_fw_auditor",
        "fw_enterprise_oauth2_rfc9207_iss_mixup_oidc_nonce_waf_auditor",
        "fw_enterprise_http_webhook_hmac_replay_window_edge_gw_auditor",
    ):
        assert name in MODULES


def test_fwv150_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV150A, "redis6379-mongo27017-elastic9200-fw-sec"),
        (FWV150B, "docker2375-kubelet10250-rt-fw-sec"),
        (FWV150C, "oauth2-rfc9207-mixup-oidc-sec"),
        (FWV150D, "http-webhook-hmac-replay-gw-sec"),
    ):
        mod.register(app)
        res = mod.run_audit({})
        assert res["count"] == 2
        assert res["items"][0]["score"] == 100
        assert res["items"][0]["grade"] == "A"
        assert res["items"][0]["findings"] == []
        assert res["items"][1]["score"] == 0
        assert res["items"][1]["grade"] == "F"
        assert len(res["items"][1]["findings"]) == 5

        client = TestClient(app)
        md = client.get(f"/network/{slug}/report.md")
        assert md.status_code == 200
        assert "Average Score:" in md.text
