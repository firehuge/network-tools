"""Tests for Firewall v3570 (FWV242A-FWV242D):
- FWV242A: Live Cloudflare DoH LOC (RFC 1876) Geolocation Exposure Auditor
- FWV242B: Moto sandbox AWS Step Functions Logging & X-Ray Tracing Auditor
- FWV242C: Moto sandbox AWS Kinesis Data Streams Encryption & Retention Auditor
- FWV242D: Moto sandbox AWS Kinesis Data Firehose Encryption & Logging Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_firehose_delivery_perimeter_sim as fw242d,
    fw_enterprise_aws_kinesis_stream_perimeter_sim as fw242c,
    fw_enterprise_aws_stepfunctions_perimeter_sim as fw242b,
    fw_enterprise_cf_doh_loc_geo_leak_audit as fw242a,
)


class _DummyReq:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    async def json(self) -> dict[str, Any]:
        return self._body


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fw242a_cf_doh_loc_live_and_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    leak = fw242a.evaluate_loc_exposure(
        "example.com",
        {"AD": False, "Answer": [{"type": 29, "data": "37 46 30.000 N 122 25 10.000 W 10.00m 10m 100m 10m"}]},
    )
    assert leak["severity"] == "medium"
    assert leak["precise_geo_leaks"] == 1
    assert "LOC_PHYSICAL_GEO_EXPOSED" in fw242a.render_markdown(leak)

    resp = asyncio.run(
        fw242a.api_audit_cf_doh_loc(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw242a.fetch_cf_doh_loc("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw242a.evaluate_loc_exposure("cloudflare.com", live["payload"])
        assert ev["precise_geo_leaks"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw242b_stepfunctions_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sfn = boto3.client("stepfunctions", region_name="us-east-1")
        sfn.create_state_machine(
            name="fw-orch",
            definition='{"StartAt":"Pass","States":{"Pass":{"Type":"Pass","End":true}}}',
            roleArn="arn:aws:iam::123456789012:role/sfn-role",
        )
        rep = fw242b.collect_stepfunctions_from_boto3(sfn, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["logging_disabled"] == 1
        assert rep["tracing_disabled"] == 1
        assert "SFN_LOGGING_DISABLED" in fw242b.render_markdown(rep)

    resp = asyncio.run(
        fw242b.api_audit_sfn_perimeter(
            _DummyReq({"region": "us-east-1", "state_machines": [{"name": "ok", "loggingConfiguration": {"level": "ALL"}, "tracingConfiguration": {"enabled": True}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw242c_kinesis_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        kin = boto3.client("kinesis", region_name="us-east-1")
        kin.create_stream(StreamName="fw-flow-stream", ShardCount=1)
        rep = fw242c.collect_kinesis_from_boto3(kin, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["unencrypted_streams"] == 1
        assert rep["short_retention_streams"] == 1
        assert "KINESIS_STREAM_UNENCRYPTED" in fw242c.render_markdown(rep)

    resp = asyncio.run(
        fw242c.api_audit_kinesis_perimeter(
            _DummyReq({"region": "us-east-1", "streams": [{"StreamName": "ok", "EncryptionType": "KMS", "RetentionPeriodHours": 72}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw242d_firehose_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        fh = boto3.client("firehose", region_name="us-east-1")
        fh.create_delivery_stream(
            DeliveryStreamName="fw-siem-fh",
            S3DestinationConfiguration={
                "RoleARN": "arn:aws:iam::123456789012:role/fh-role",
                "BucketARN": "arn:aws:s3:::fw-siem-bucket",
            },
        )
        rep = fw242d.collect_firehose_from_boto3(fh, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["unencrypted_delivery_streams"] == 1
        assert "FIREHOSE_SSE_DISABLED" in fw242d.render_markdown(rep)

    resp = asyncio.run(
        fw242d.api_audit_firehose_perimeter(
            _DummyReq({"region": "us-east-1", "delivery_streams": [{"DeliveryStreamName": "ok", "DeliveryStreamEncryptionConfiguration": {"Status": "ENABLED"}, "Destinations": []}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
