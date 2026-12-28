"""Tests for Firewall v3610 (FWV246A-FWV246D):
- FWV246A: Live Cloudflare DoH CDS (RFC 7344) DNSSEC Child-DS Auditor
- FWV246B: Moto sandbox AWS Athena WorkGroup Perimeter Auditor
- FWV246C: Moto sandbox AWS EventBridge Bus Policy Perimeter Auditor
- FWV246D: Moto sandbox AWS Auto Scaling Launch-Config Public-IP & IMDSv2 Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_asg_launch_config_perimeter_sim as fw246d,
    fw_enterprise_aws_athena_workgroup_perimeter_sim as fw246b,
    fw_enterprise_aws_eventbridge_bus_perimeter_sim as fw246c,
    fw_enterprise_cf_doh_cds_dnssec_audit as fw246a,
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


def test_fw246a_cf_doh_cds_live_and_weak(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    weak = fw246a.evaluate_cds_records(
        "example.com",
        {"AD": False, "Answer": [{"type": 59, "data": "12345 5 1 AABBCCDD"}]},
    )
    assert weak["severity"] == "high"
    assert weak["weak_digest_records"] == 1
    assert weak["weak_alg_records"] == 1
    assert "CDS_SHA1_DIGEST" in fw246a.render_markdown(weak)

    resp = asyncio.run(
        fw246a.api_audit_cf_doh_cds(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw246a.fetch_cf_doh_cds("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw246a.evaluate_cds_records("cloudflare.com", live["payload"])
        assert ev["dnssec_ad"] is True
        assert ev["weak_digest_records"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw246b_athena_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ath = boto3.client("athena", region_name="us-east-1")
        ath.create_work_group(
            Name="fw-wg",
            Configuration={"EnforceWorkGroupConfiguration": False, "ResultConfiguration": {"OutputLocation": "s3://example-bucket/out/"}},
        )
        rep = fw246b.collect_athena_from_boto3(ath, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["unenforced_workgroups"] >= 1
        assert rep["unencrypted_workgroups"] >= 1
        assert "ATHENA_RESULTS_UNENCRYPTED" in fw246b.render_markdown(rep)

    resp = asyncio.run(
        fw246b.api_audit_athena_perimeter(
            _DummyReq({"region": "us-east-1", "workgroups": [{"Name": "ok", "Configuration": {"EnforceWorkGroupConfiguration": True, "ResultConfiguration": {"EncryptionConfiguration": {"EncryptionOption": "SSE_KMS"}}}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw246c_eventbridge_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ev = boto3.client("events", region_name="us-east-1")
        ev.create_event_bus(Name="fw-bus")
        ev.put_permission(EventBusName="fw-bus", StatementId="open-stmt", Action="events:PutEvents", Principal="*")
        rep = fw246c.collect_eventbridge_from_boto3(ev, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["open_policy_buses"] == 1
        assert "EVENTBRIDGE_WILDCARD_PRINCIPAL_POLICY" in fw246c.render_markdown(rep)

    resp = asyncio.run(
        fw246c.api_audit_eventbridge_perimeter(
            _DummyReq({"region": "us-east-1", "buses": [{"Name": "ok", "Policy": ""}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw246d_asg_lc_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        asg = boto3.client("autoscaling", region_name="us-east-1")
        asg.create_launch_configuration(
            LaunchConfigurationName="fw-lc",
            ImageId="ami-12345678",
            InstanceType="t3.micro",
            AssociatePublicIpAddress=True,
            MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"},
        )
        rep = fw246d.collect_asg_lc_from_boto3(asg, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["public_ip_configs"] == 1
        assert rep["imdsv1_allowed_configs"] == 1
        assert "ASG_LC_IMDSV2_NOT_REQUIRED" in fw246d.render_markdown(rep)

    resp = asyncio.run(
        fw246d.api_audit_asg_lc_perimeter(
            _DummyReq({"region": "us-east-1", "launch_configs": [{"LaunchConfigurationName": "ok", "AssociatePublicIpAddress": False, "MetadataOptions": {"HttpTokens": "required"}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
