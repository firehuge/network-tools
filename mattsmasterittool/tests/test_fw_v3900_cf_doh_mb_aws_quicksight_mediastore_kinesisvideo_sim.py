"""Tests for Firewall v3900 (FWV275A-FWV275D): live CF DoH MB + Moto sandbox AWS QuickSight, MediaStore, Kinesis Video."""
from __future__ import annotations

import json
import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_kinesisvideo_kms_sim as mod_kv,
    fw_enterprise_aws_mediastore_policy_sim as mod_ms,
    fw_enterprise_aws_quicksight_sharing_sim as mod_qs,
    fw_enterprise_cf_doh_mb_audit as mod_mb,
)

ACCOUNT = "123456789012"


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_mb, mod_qs, mod_ms, mod_kv):
        mod.register(app)
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        stub = types.ModuleType("app.p4.apiq")
        stub.authenticate = lambda req, scope: {"sub": "tester", "scope": scope}  # type: ignore[attr-defined]
        stub.allowed_orgs = lambda tok: ["org-1"]  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
    return TestClient(app)


def test_cf_doh_mb_live_and_evaluator() -> None:
    rep = mod_mb.audit_domains_mb(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["mb_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_mb.evaluate_mb_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 7, "data": "mail.example.org."}]},
    )
    assert flagged["mb_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_quicksight_sharing_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        qs = boto3.client("quicksight", region_name="us-east-1")
        qs.update_account_settings(AwsAccountId=ACCOUNT, DefaultNamespace="default", TerminationProtectionEnabled=True)
        rep = mod_qs.audit_aws_quicksight_settings(qs, ACCOUNT)
        assert rep["mode"] == "sandbox"
        assert rep["public_sharing_count"] == 0
        assert rep["results"][0]["risk_level"] == "pass"
        qs.update_public_sharing_settings(AwsAccountId=ACCOUNT, PublicSharingEnabled=True)
        exposed = mod_qs.audit_aws_quicksight_settings(qs, ACCOUNT)
        assert exposed["public_sharing_count"] == 1
        assert exposed["high_risk_count"] == 1


def test_aws_mediastore_policy_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ms = boto3.client("mediastore", region_name="us-east-1")
        ms.create_container(ContainerName="media-public")
        ms.put_container_policy(ContainerName="media-public", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "mediastore:GetObject", "Resource": "*"}]}))
        ms.create_container(ContainerName="media-private")
        ms.put_container_policy(ContainerName="media-private", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/media-reader"}, "Action": "mediastore:GetObject", "Resource": "*"}]}))
        ms.create_container(ContainerName="media-nopolicy")
        rep = mod_ms.audit_aws_mediastore_containers(ms)
        assert rep["mode"] == "sandbox"
        assert rep["container_count"] == 3
        assert rep["public_container_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["container_name"]: r for r in rep["results"]}
        assert by_name["media-private"]["risk_level"] == "pass"
        assert by_name["media-nopolicy"]["policy_present"] is False
        assert by_name["media-nopolicy"]["risk_level"] == "medium"


def test_aws_kinesisvideo_kms_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        kv = boto3.client("kinesisvideo", region_name="us-east-1")
        kv.create_stream(StreamName="cam-default", DataRetentionInHours=24)
        kv.create_stream(StreamName="cam-cmk", DataRetentionInHours=24, KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/cmk-kv")
        rep = mod_kv.audit_aws_kinesisvideo_streams(kv)
        assert rep["mode"] == "sandbox"
        assert rep["stream_count"] == 2
        assert rep["default_key_count"] == 1
        by_name = {r["stream_name"]: r for r in rep["results"]}
        assert by_name["cam-cmk"]["customer_managed_kms"] is True
        assert by_name["cam-default"]["risk_level"] == "medium"


def test_v3900_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-mb/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-quicksight-sharing/audit", json={"settings": {"AccountName": "a", "PublicSharingEnabled": True}})
    assert r2.status_code == 200 and r2.json()["high_risk_count"] == 1
    r3 = client.post("/api/v1/network/aws-mediastore-policy/audit", json={"containers": [{"Name": "c1", "Policy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}}]})
    assert r3.status_code == 200 and r3.json()["high_risk_count"] == 1
    r4 = client.post("/api/v1/network/aws-kinesisvideo-kms/audit", json={"streams": [{"StreamName": "s1"}]})
    assert r4.status_code == 200 and r4.json()["default_key_count"] == 1
    for md_path in (
        "/network/cf-doh-mb/report.md",
        "/network/aws-quicksight-sharing/report.md",
        "/network/aws-mediastore-policy/report.md",
        "/network/aws-kinesisvideo-kms/report.md",
    ):
        assert client.get(md_path).status_code == 200
