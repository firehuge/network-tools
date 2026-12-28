"""v3450: Live zero-key Chocolatey Community Repository v2 auditor + Moto AWS S3/IAM/KMS posture gate."""

import pytest

from app.p4.sbom import (
    audit_aws_s3_iam_kms_server_hardening,
    audit_server_chocolatey_packages_drift,
    fetch_chocolatey_package_metadata,
)


def test_chocolatey_validation_rejects_bad_ids():
    with pytest.raises(ValueError):
        fetch_chocolatey_package_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_chocolatey_package_metadata("7zip' or 1=1")


def test_chocolatey_live_zero_key_fetch_7zip():
    meta = fetch_chocolatey_package_metadata("7zip")
    assert meta["schema"] == "mmit.server.chocolatey_metadata.v1"
    assert meta["package_id"] == "7zip"
    assert meta["latest_version"]
    assert meta["versions_sampled"] >= 1


def test_chocolatey_drift_scoring():
    upstream = {
        "7zip": {"latest_version": "24.9.0"},
        "git": {"latest_version": "2.49.0"},
    }
    res = audit_server_chocolatey_packages_drift(
        [
            {"host": "192.0.2.80", "package": "7zip", "version": "24.9.0"},
            {"host": "192.0.2.81", "package": "7zip", "version": "22.1.0"},
            {"host": "192.0.2.82", "package": "git", "version": "2.49.0-beta1"},
            {"host": "192.0.2.83", "package": "unknown-pkg", "version": "1.0.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.chocolatey_drift.v1"
    assert res["packages_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "major_chocolatey_package_drift",
        "chocolatey_prerelease_installed",
        "chocolatey_metadata_missing",
    }.issubset(types)


def test_moto_aws_s3_iam_kms_hardening_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")

        # Weak IAM password policy
        iam.update_account_password_policy(MinimumPasswordLength=8, MaxPasswordAge=180)

        # 1 unversioned bucket + 1 versioned bucket
        s3.create_bucket(Bucket="srv-bkt-unversioned")
        s3.create_bucket(Bucket="srv-bkt-versioned")
        s3.put_bucket_versioning(Bucket="srv-bkt-versioned", VersioningConfiguration={"Status": "Enabled"})

        # 1 KMS key without rotation + 1 with rotation enabled
        kms.create_key(Description="srv-key-no-rot")
        k2 = kms.create_key(Description="srv-key-rot")["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=k2)

        report = audit_aws_s3_iam_kms_server_hardening(
            s3_client=s3,
            iam_client=iam,
            kms_client=kms,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_s3_iam_kms_hardening.v1"
        assert report["buckets_checked"] == 2
        assert report["keys_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_iam_password_min_length_weak",
            "aws_iam_password_max_age_excessive",
            "aws_s3_bucket_versioning_disabled",
            "aws_kms_customer_key_rotation_disabled",
        }
        assert report["score"] == 58
        assert report["grade"] == "F"
