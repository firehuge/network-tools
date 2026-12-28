"""v3480: Live zero-key VS Code Server auditor + Moto AWS IAM Console MFA/Multi-Key/Direct-Policy gate."""

import json
import pytest

from app.p4.patching import (
    audit_aws_iam_users_mfa_and_keys_server_posture,
    audit_server_vscode_drift,
    fetch_vscode_server_release,
)


def test_vscode_validation_rejects_unknown_platform_or_channel():
    with pytest.raises(ValueError):
        fetch_vscode_server_release("../evil")
    with pytest.raises(ValueError):
        fetch_vscode_server_release("server-linux-x64", channel="nightly")


def test_vscode_live_zero_key_fetch_server_linux_x64():
    meta = fetch_vscode_server_release("server-linux-x64")
    assert meta["schema"] == "mmit.server.vscode_release_metadata.v1"
    assert meta["platform"] == "server-linux-x64"
    assert meta["product_version"]
    assert len(meta["sha256"]) == 64


def test_vscode_server_drift_and_sha256_scoring():
    upstream = {
        "server-linux-x64": {
            "product_version": "1.151.1",
            "sha256": "a" * 64,
        },
    }
    res = audit_server_vscode_drift(
        [
            {"host": "192.0.2.110", "platform": "server-linux-x64", "product_version": "1.151.1", "sha256": "a" * 64},
            {"host": "192.0.2.111", "platform": "server-linux-x64", "product_version": "1.151.1", "sha256": "b" * 64},
            {"host": "192.0.2.112", "platform": "server-linux-x64", "product_version": "1.140.0"},
            {"host": "192.0.2.113", "platform": "server-linux-arm64", "product_version": "1.151.1"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.vscode_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "vscode_server_sha256_mismatch",
        "major_vscode_server_drift",
        "vscode_release_metadata_missing",
    }


def test_moto_aws_iam_users_mfa_and_keys_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")

        # 1 compliant service user (no console, 1 active key, no direct policy)
        iam.create_user(UserName="svc-ops-clean")
        iam.create_access_key(UserName="svc-ops-clean")

        # 1 non-compliant user (console login without MFA, 2 active keys, inline policy)
        iam.create_user(UserName="svc-ops-risky")
        iam.create_login_profile(UserName="svc-ops-risky", Password="SimTestPassword!99")
        iam.create_access_key(UserName="svc-ops-risky")
        iam.create_access_key(UserName="svc-ops-risky")
        iam.put_user_policy(
            UserName="svc-ops-risky",
            PolicyName="direct-readonly",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
            }),
        )

        report = audit_aws_iam_users_mfa_and_keys_server_posture(iam_client=iam)
        assert report["schema"] == "mmit.server.aws_iam_users_mfa_keys_posture.v1"
        assert report["users_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_iam_console_user_missing_mfa",
            "aws_iam_user_multiple_active_access_keys",
            "aws_iam_user_direct_policy_attached",
        }
        assert report["score"] == 44
        assert report["grade"] == "F"
