"""Tests for Firewall v3600 (FWV245A-FWV245D):
- FWV245A: Live Cloudflare DoH SVCB (RFC 9460) Edge Service-Binding Auditor
- FWV245B: Moto sandbox AWS SageMaker Notebook Perimeter Auditor
- FWV245C: Moto sandbox AWS DAX Cluster SSE & TLS Encryption Auditor
- FWV245D: Moto sandbox AWS DMS Replication Instance Perimeter Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_dax_cluster_tls_sim as fw245c,
    fw_enterprise_aws_dms_replication_perimeter_sim as fw245d,
    fw_enterprise_aws_sagemaker_notebook_perimeter_sim as fw245b,
    fw_enterprise_cf_doh_svcb_edge_audit as fw245a,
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


def test_fw245a_cf_doh_svcb_live_and_legacy(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    leg = fw245a.evaluate_svcb_records(
        "example.com",
        {"AD": False, "Answer": [{"type": 64, "data": '1 . alpn="http/1.1"'}]},
    )
    assert leg["severity"] == "medium"
    assert leg["legacy_alpn_records"] == 1
    assert leg["missing_ech_records"] == 1
    assert "SVCB_LEGACY_ALPN_ONLY" in fw245a.render_markdown(leg)

    resp = asyncio.run(
        fw245a.api_audit_cf_doh_svcb(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw245a.fetch_cf_doh_svcb("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw245a.evaluate_svcb_records("cloudflare.com", live["payload"])
        assert ev["legacy_alpn_records"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw245b_sagemaker_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sm = boto3.client("sagemaker", region_name="us-east-1")
        sm.create_notebook_instance(
            NotebookInstanceName="fw-nb",
            InstanceType="ml.t3.medium",
            RoleArn="arn:aws:iam::123456789012:role/sm-role",
        )
        rep = fw245b.collect_sagemaker_from_boto3(sm, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["direct_internet_notebooks"] == 1
        assert rep["unencrypted_notebooks"] == 1
        assert "SAGEMAKER_DIRECT_INTERNET_ENABLED" in fw245b.render_markdown(rep)

    resp = asyncio.run(
        fw245b.api_audit_sagemaker_perimeter(
            _DummyReq({"region": "us-east-1", "notebooks": [{"NotebookInstanceName": "ok", "DirectInternetAccess": "Disabled", "RootAccess": "Disabled", "KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw245c_dax_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        dax = boto3.client("dax", region_name="us-east-1")
        dax.create_cluster(
            ClusterName="fw-dax",
            NodeType="dax.r5.large",
            ReplicationFactor=1,
            IamRoleArn="arn:aws:iam::123456789012:role/dax-role",
        )
        rep = fw245c.collect_dax_from_boto3(dax, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["sse_disabled_clusters"] == 1
        assert rep["non_tls_clusters"] == 1
        assert "DAX_IN_TRANSIT_TLS_DISABLED" in fw245c.render_markdown(rep)

    resp = asyncio.run(
        fw245c.api_audit_dax_perimeter(
            _DummyReq({"region": "us-east-1", "clusters": [{"ClusterName": "ok", "SSEDescription": {"Status": "ENABLED"}, "ClusterEndpointEncryptionType": "TLS"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw245d_dms_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        dms = boto3.client("dms", region_name="us-east-1")
        dms.create_replication_instance(
            ReplicationInstanceIdentifier="fw-dms",
            ReplicationInstanceClass="dms.t3.medium",
            PubliclyAccessible=True,
            MultiAZ=False,
            AutoMinorVersionUpgrade=False,
        )
        rep = fw245d.collect_dms_from_boto3(dms, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["public_instances"] == 1
        assert rep["single_az_instances"] == 1
        assert rep["no_auto_upgrade_instances"] == 1
        assert "DMS_PUBLICLY_ACCESSIBLE" in fw245d.render_markdown(rep)

    resp = asyncio.run(
        fw245d.api_audit_dms_perimeter(
            _DummyReq({"region": "us-east-1", "instances": [{"ReplicationInstanceIdentifier": "ok", "PubliclyAccessible": False, "MultiAZ": True, "AutoMinorVersionUpgrade": True}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
