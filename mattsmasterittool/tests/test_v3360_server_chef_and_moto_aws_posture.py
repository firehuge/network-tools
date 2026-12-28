"""v3360: Live zero-key Chef Supermarket v1 auditor + Moto AWS posture simulator gate."""
from __future__ import annotations

import datetime as dt
import inspect
import json
import httpx
import pytest

from app.p4 import patching


def test_chef_supermarket_rejects_invalid_cookbook():
    with pytest.raises(ValueError):
        patching.fetch_chef_supermarket_cookbook_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        patching.fetch_chef_supermarket_cookbook_metadata("bad name!")


def test_fetch_chef_supermarket_parses_payload(monkeypatch):
    class _Resp:
        content = json.dumps({
            "name": "nginx",
            "maintainer": "sous-chefs",
            "deprecated": False,
            "replacement": None,
            "latest_version": "https://supermarket.chef.io/api/v1/cookbooks/nginx/versions/12.4.0",
            "versions": ["https://supermarket.chef.io/api/v1/cookbooks/nginx/versions/12.4.0"],
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = patching.fetch_chef_supermarket_cookbook_metadata("nginx")
    assert meta["schema"] == "mmit.server.chef_supermarket_cookbook.v1"
    assert meta["cookbook"] == "nginx"
    assert meta["latest_version"] == "12.4.0"
    assert meta["deprecated"] is False


def test_audit_server_chef_cookbooks_drift():
    snaps = {
        "nginx": {"latest_version": "12.4.0", "deprecated": False, "replacement": ""},
        "postgresql": {"latest_version": "11.5.0", "deprecated": False, "replacement": ""},
        "apt": {"latest_version": "7.4.2", "deprecated": True, "replacement": "built-in"},
    }
    installed = [
        {"host": "192.0.2.160", "cookbook": "nginx", "installed_version": "11.2.0"},
        {"host": "192.0.2.160", "cookbook": "postgresql", "installed_version": "11.1.0"},
        {"host": "192.0.2.161", "cookbook": "apt", "installed_version": "7.4.2"},
        {"host": "192.0.2.161", "cookbook": "custom-unlisted", "installed_version": "0.1.0"},
    ]
    res = patching.audit_server_chef_cookbooks_drift(installed, snaps)
    assert res["schema"] == "mmit.server.chef_supermarket_drift.v1"
    assert res["cookbooks_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "major_chef_cookbook_drift" in types
    assert "minor_or_patch_chef_cookbook_drift" in types
    assert "deprecated_chef_cookbook_installed" in types
    assert "chef_cookbook_metadata_missing" in types
    assert res["score"] < 100


def test_moto_aws_posture_5_service_simulator_gate(monkeypatch):
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    from app.p4 import awsposture

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")

    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="mmit-sim-open-bucket")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        sg = ec2.create_security_group(GroupName="mmit-sim-ssh-open", Description="sim", VpcId=vpc_id)
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
        )
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_user(UserName="sim-ops-user")
        kms = boto3.client("kms", region_name="us-east-1")
        kms.create_key(Description="mmit-sim-key-no-rotation")
        ct = boto3.client("cloudtrail", region_name="us-east-1")
        ct.create_trail(Name="mmit-sim-trail", S3BucketName="mmit-sim-open-bucket", IsMultiRegionTrail=False)

        session = boto3.Session(region_name="us-east-1")
        acct = session.client("sts").get_caller_identity()["Account"]
        now_utc = dt.datetime.now(dt.timezone.utc)
        findings = []
        for fn_name in ("_check_iam", "_check_s3", "_check_ec2_and_sg", "_check_cloudtrail", "_check_kms"):
            fn = getattr(awsposture, fn_name)
            params = list(inspect.signature(fn).parameters.keys())
            kwargs = {}
            for pname in params:
                if pname in ("sess", "session"):
                    kwargs[pname] = session
                elif pname == "region":
                    kwargs[pname] = "us-east-1"
                elif pname == "acct":
                    kwargs[pname] = acct
                elif pname == "now_utc":
                    kwargs[pname] = now_utc
            findings.extend(fn(**kwargs))

        failed_ids = {f["check_id"] for f in findings if f.get("status") == "fail"}
        assert "SG-OPEN-SENSITIVE" in failed_ids
        assert "S3-PUBLIC-ACCESS-BLOCK" in failed_ids
        assert "KMS-KEY-ROTATION" in failed_ids
        assert "CT-MULTI-REGION-LOGGING" in failed_ids
