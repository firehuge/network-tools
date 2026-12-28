"""Tests for Firewall v3790 (FWV264A-FWV264D): live CF DoH LP + Moto sandbox AWS SNS/IAM-Group/S3-Lifecycle."""
from __future__ import annotations

import json
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_iam_group_hygiene_sim as mod_grp,
    fw_enterprise_aws_s3_lifecycle_abort_sim as mod_lc,
    fw_enterprise_aws_sns_subscription_sim as mod_sns,
    fw_enterprise_cf_doh_lp_audit as mod_lp,
)


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"org_ids": [1], "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"org_ids": [1], "scope": scope},
                allowed_orgs=lambda tok: [1],
            ),
        )


def test_cf_doh_lp_live_and_eval() -> None:
    live = mod_lp.audit_cf_doh_lp(["cloudflare.com"])
    assert live["domain_count"] == 1
    assert live["results"][0]["http_status"] == 200
    assert live["results"][0]["dns_status"] == 0
    assert live["results"][0]["dnssec_ad"] is True

    good = mod_lp.evaluate_lp_response(
        "node.example.org",
        200,
        {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 107, "data": "10 l64-a.example.org."},
                {"type": 107, "data": "20 l64-b.example.org."},
            ],
        },
    )
    assert good["risk_level"] == "pass"
    assert good["valid_pointer_count"] == 2

    loop = mod_lp.evaluate_lp_response(
        "loop.example.org",
        200,
        {"Status": 0, "AD": True, "Answer": [{"type": 107, "data": "10 loop.example.org."}]},
    )
    assert loop["risk_level"] == "high"


def test_aws_sns_subscription_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sns = boto3.client("sns", region_name="us-east-1")
        t_arn = sns.create_topic(Name="sec-alerts")["TopicArn"]
        sns.subscribe(TopicArn=t_arn, Protocol="http", Endpoint="http://hooks.example.org/plain")
        sns.subscribe(TopicArn=t_arn, Protocol="https", Endpoint="https://hooks.example.org/tls")
        rep = mod_sns.audit_aws_sns_subscriptions(sns)
        assert rep["mode"] == "sandbox"
        assert rep["subscription_count"] == 2
        assert rep["cleartext_http_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_iam_group_hygiene_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_group(GroupName="legacy-admins")
        iam.put_group_policy(
            GroupName="legacy-admins",
            PolicyName="wildcard-inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
        )
        iam.create_group(GroupName="clean-ops")
        iam.create_user(UserName="alice")
        iam.add_user_to_group(GroupName="clean-ops", UserName="alice")
        rep = mod_grp.audit_aws_iam_groups(iam)
        assert rep["mode"] == "sandbox"
        assert rep["group_count"] == 2
        assert rep["wildcard_admin_count"] == 1
        assert rep["empty_group_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_s3_lifecycle_abort_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="bkt-no-lifecycle-1")
        s3.create_bucket(Bucket="bkt-good-lifecycle-2")
        s3.put_bucket_lifecycle_configuration(
            Bucket="bkt-good-lifecycle-2",
            LifecycleConfiguration={
                "Rules": [
                    {
                        "ID": "abort-mpu-7d",
                        "Status": "Enabled",
                        "Filter": {"Prefix": ""},
                        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
                    }
                ]
            },
        )
        rep = mod_lc.audit_aws_s3_lifecycle(s3, bucket_names=["bkt-no-lifecycle-1", "bkt-good-lifecycle-2"])
        assert rep["mode"] == "sandbox"
        assert rep["bucket_count"] == 2
        assert rep["missing_abort_mpu_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3790_routes_and_exports(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    app = FastAPI()
    for mod in (mod_lp, mod_sns, mod_grp, mod_lc):
        mod.register(app)
    client = TestClient(app)

    assert client.post("/api/v1/network/aws-sns-subscription/audit", json={"subscriptions": []}).status_code == 200
    assert client.post("/api/v1/network/aws-iam-group-hygiene/audit", json={"groups": []}).status_code == 200
    assert client.post("/api/v1/network/aws-s3-lifecycle-abort/audit", json={"buckets": []}).status_code == 200
    for path in (
        "/network/cf-doh-lp/export.md",
        "/network/aws-sns-subscription/export.md",
        "/network/aws-iam-group-hygiene/export.md",
        "/network/aws-s3-lifecycle-abort/export.md",
    ):
        r = client.get(path)
        assert r.status_code == 200
        assert r.text.startswith("# ")
