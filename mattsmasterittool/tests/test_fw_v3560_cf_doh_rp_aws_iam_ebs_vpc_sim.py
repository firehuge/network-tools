"""Tests for Firewall v3560 (FWV241A-FWV241D):
- FWV241A: Live Cloudflare DoH RP (RFC 1183) Contact Leak Auditor
- FWV241B: Moto sandbox AWS IAM Managed Policy & Role Trust Auditor
- FWV241C: Moto sandbox AWS EC2 EBS Default Encryption & Public Snapshot Auditor
- FWV241D: Moto sandbox AWS VPC Flow Logs & Open NACL Perimeter Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_ebs_snapshot_perimeter_sim as fw241c,
    fw_enterprise_aws_iam_policy_perimeter_sim as fw241b,
    fw_enterprise_aws_vpc_flowlogs_nacls_sim as fw241d,
    fw_enterprise_cf_doh_rp_contact_leak_audit as fw241a,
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


def test_fw241a_cf_doh_rp_live_and_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    leak = fw241a.evaluate_rp_exposure(
        "example.com",
        {"AD": False, "Answer": [{"type": 17, "data": "jdoe.example.com. contact.example.com."}]},
    )
    assert leak["severity"] == "high"
    assert leak["personal_mbox_leaks"] == 1
    assert leak["txt_pointer_count"] == 1
    assert "RP_PERSONAL_MAILBOX_LEAK" in fw241a.render_markdown(leak)

    resp = asyncio.run(
        fw241a.api_audit_cf_doh_rp(
            _DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw241a.fetch_cf_doh_rp("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw241a.evaluate_rp_exposure("cloudflare.com", live["payload"])
        assert ev["personal_mbox_leaks"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw241b_iam_perimeter_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_policy(
            PolicyName="overbroad-admin",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
        )
        iam.create_role(
            RoleName="open-trust-role",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}),
        )
        rep = fw241b.collect_iam_from_boto3(iam)
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["wildcard_admin_policies"] == 1
        assert rep["wildcard_trust_roles"] == 1
        assert "IAM_WILDCARD_ADMIN_POLICY" in fw241b.render_markdown(rep)

    resp = asyncio.run(fw241b.api_audit_iam_perimeter(_DummyReq({"policies": [], "roles": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw241c_ebs_snapshot_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
        snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])
        ec2.modify_snapshot_attribute(
            SnapshotId=snap["SnapshotId"],
            Attribute="createVolumePermission",
            OperationType="add",
            GroupNames=["all"],
        )
        rep = fw241c.collect_ebs_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["ebs_default_encryption"] is False
        assert rep["unencrypted_volumes"] >= 1
        assert rep["public_snapshots"] == 1
        assert "EBS_SNAPSHOT_PUBLIC" in fw241c.render_markdown(rep)

    resp = asyncio.run(
        fw241c.api_audit_ebs_perimeter(
            _DummyReq({"region": "us-east-1", "ebs_default_encryption": True, "volumes": [], "snapshots": []})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw241d_vpc_flowlogs_nacls_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        rep = fw241d.collect_vpc_flowlogs_nacls_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["vpcs_without_flowlogs"] >= 1
        assert rep["open_admin_nacls"] >= 1
        assert "VPC_FLOW_LOGS_MISSING" in fw241d.render_markdown(rep)

    resp = asyncio.run(
        fw241d.api_audit_vpc_fl_nacls(
            _DummyReq({"region": "us-east-1", "vpcs": [{"VpcId": "vpc-1"}], "flow_logs": [{"ResourceId": "vpc-1", "FlowLogStatus": "ACTIVE"}], "network_acls": []})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
