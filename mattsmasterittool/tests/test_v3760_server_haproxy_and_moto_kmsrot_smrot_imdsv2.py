import pytest

from app.p4.patching import (
    audit_aws_kmsrot_smrot_imdsv2_posture,
    audit_haproxy_server_fleet_lifecycle,
    fetch_haproxy_release_lifecycle,
)


def test_live_haproxy_release_lifecycle():
    res = fetch_haproxy_release_lifecycle()
    assert res["schema"] == "mmit.server.haproxy_release_lifecycle.v1"
    assert res["cycle_count"] >= 10


def test_haproxy_fleet_lifecycle_scoring():
    by_cycle = {
        "3.5": {"cycle": "3.5", "eol": "2028-01-01", "eol_flag": False, "latest": "3.5.2", "lts": False},
        "3.4": {"cycle": "3.4", "eol": "2031-04-01", "eol_flag": False, "latest": "3.4.11", "lts": True},
        "2.9": {"cycle": "2.9", "eol": "2025-03-01", "eol_flag": False, "latest": "2.9.15", "lts": False},
    }
    rep = audit_haproxy_server_fleet_lifecycle(
        [
            {"host": "192.0.2.20", "installed_version": "3.4.11"},
            {"host": "192.0.2.21", "installed_version": "3.4.2"},
            {"host": "192.0.2.22", "installed_version": "3.5.2"},
            {"host": "192.0.2.23", "installed_version": "2.9.15"},
            {"host": "192.0.2.24", "installed_version": "1.8.30"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert types == {"haproxy_patch_drift", "haproxy_non_lts_branch", "haproxy_eol_branch", "haproxy_eol_or_unknown_cycle"}
    assert rep["score"] == 100 - 60 - 8 - 3


def test_moto_aws_kmsrot_smrot_imdsv2_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        kms.create_key(Description="srv-cmk")
        sm.create_secret(Name="srv-db-cred", SecretString="example")
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, MetadataOptions={"HttpTokens": "optional"})

        rep = audit_aws_kmsrot_smrot_imdsv2_posture(kms_client=kms, secretsmanager_client=sm, ec2_client=ec2)
        assert rep["schema"] == "mmit.server.aws_kmsrot_smrot_imdsv2_posture.v1"
        assert rep["kms_keys_checked"] == 1
        assert rep["secrets_checked"] == 1
        assert rep["instances_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert types == {"aws_kms_cmk_rotation_disabled", "aws_secretsmanager_rotation_disabled", "aws_ec2_imdsv2_not_enforced"}
        assert rep["score"] == 100 - 18 - 16


def test_moto_aws_kmsrot_imdsv2_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        kid = kms.create_key(Description="srv-cmk")["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=kid)
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, MetadataOptions={"HttpTokens": "required"})

        rep = audit_aws_kmsrot_smrot_imdsv2_posture(kms_client=kms, secretsmanager_client=sm, ec2_client=ec2)
        assert rep["findings"] == []
        assert rep["grade"] == "A"
