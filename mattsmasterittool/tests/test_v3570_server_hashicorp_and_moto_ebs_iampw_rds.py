import pytest

from app.p4.sbom import (
    audit_aws_ebs_iam_pw_rds_enc_posture,
    audit_hashicorp_server_fleet_drift,
    fetch_hashicorp_latest_release,
)


def test_live_hashicorp_releases_api_vault():
    res = fetch_hashicorp_latest_release("vault")
    assert res["schema"] == "mmit.server.hashicorp_latest_release.v1"
    assert res["product"] == "vault"
    assert res["version"] and "." in res["version"]
    assert res["build_count"] >= 1
    assert res["url_shasums"].startswith("https://releases.hashicorp.com/")


def test_hashicorp_invalid_product_rejected():
    with pytest.raises(ValueError):
        fetch_hashicorp_latest_release("../etc/passwd")


def test_hashicorp_server_fleet_drift_scoring():
    rep = audit_hashicorp_server_fleet_drift(
        [
            {"host": "192.0.2.10", "product": "vault", "installed_version": "2.2.3"},
            {"host": "192.0.2.11", "product": "vault", "installed_version": "1.18.4"},
            {"host": "192.0.2.12", "product": "consul", "installed_version": "1.19.0"},
            {"host": "192.0.2.13", "product": "consul", "installed_version": "1.20.1"},
            {"host": "192.0.2.14", "product": "unknown-bin", "installed_version": "1.0.0"},
        ],
        latest_by_product={"vault": "2.2.3", "consul": "1.20.2"},
    )
    assert rep["schema"] == "mmit.server.hashicorp_fleet_drift.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "major_hashicorp_release_drift" in types
    assert "minor_hashicorp_release_drift" in types
    assert "patch_hashicorp_release_drift" in types
    assert "unknown_hashicorp_product" in types
    assert rep["score"] < 50


def test_moto_aws_ebs_iam_pw_rds_enc_posture_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, Encrypted=False)
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, Encrypted=True)
        rds.create_db_instance(
            DBInstanceIdentifier="srv-db-bad",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            PubliclyAccessible=True,
            StorageEncrypted=False,
        )

        rep = audit_aws_ebs_iam_pw_rds_enc_posture(
            ec2_client=ec2,
            iam_client=iam,
            rds_client=rds,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ebs_iam_pw_rds_enc_posture.v1"
        assert rep["volumes_checked"] == 2
        assert rep["iam_policy_present"] is False
        assert rep["rds_instances_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ebs_volume_unencrypted" in types
        assert "aws_iam_password_policy_missing" in types
        assert "aws_rds_instance_publicly_accessible" in types
        assert "aws_rds_instance_unencrypted" in types
        assert rep["grade"] == "F"


def test_moto_aws_ebs_iam_pw_rds_enc_posture_clean_and_weak_pw():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, Encrypted=True)
        iam.update_account_password_policy(
            MinimumPasswordLength=16,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            RequireNumbers=True,
            RequireSymbols=True,
            PasswordReusePrevention=24,
        )
        rds.create_db_instance(
            DBInstanceIdentifier="srv-db-good",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            PubliclyAccessible=False,
            StorageEncrypted=True,
        )

        rep_clean = audit_aws_ebs_iam_pw_rds_enc_posture(
            ec2_client=ec2,
            iam_client=iam,
            rds_client=rds,
            region="us-east-1",
        )
        assert rep_clean["score"] == 100
        assert rep_clean["grade"] == "A"
        assert rep_clean["findings"] == []

        iam.update_account_password_policy(
            MinimumPasswordLength=8,
            RequireUppercaseCharacters=False,
            RequireLowercaseCharacters=True,
            RequireNumbers=True,
            RequireSymbols=False,
            PasswordReusePrevention=5,
        )
        rep_weak = audit_aws_ebs_iam_pw_rds_enc_posture(
            ec2_client=ec2,
            iam_client=iam,
            rds_client=rds,
            region="us-east-1",
        )
        assert any(f["type"] == "aws_iam_password_policy_weak" for f in rep_weak["findings"])
