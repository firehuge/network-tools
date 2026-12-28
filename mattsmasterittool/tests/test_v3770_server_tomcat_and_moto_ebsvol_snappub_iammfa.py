import pytest

from app.p4.sbom import (
    audit_aws_ebsvol_snappub_iammfa_posture,
    audit_tomcat_server_fleet_lifecycle,
    fetch_tomcat_release_lifecycle,
)


def test_live_tomcat_release_lifecycle():
    res = fetch_tomcat_release_lifecycle()
    assert res["schema"] == "mmit.server.tomcat_release_lifecycle.v1"
    assert res["cycle_count"] >= 5


def test_tomcat_fleet_lifecycle_scoring():
    by_cycle = {
        "11.0": {"cycle": "11.0", "eol": "", "eol_flag": False, "latest": "11.0.15"},
        "8.5": {"cycle": "8.5", "eol": "2024-03-31", "eol_flag": False, "latest": "8.5.100"},
    }
    rep = audit_tomcat_server_fleet_lifecycle(
        [
            {"host": "192.0.2.30", "installed_version": "11.0.15"},
            {"host": "192.0.2.31", "installed_version": "11.0.2"},
            {"host": "192.0.2.32", "installed_version": "8.5.100"},
            {"host": "192.0.2.33", "installed_version": "7.0.109"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert types == {"tomcat_patch_drift", "tomcat_eol_branch", "tomcat_eol_or_unknown_cycle"}
    assert rep["score"] == 100 - 60 - 8


def test_moto_aws_ebsvol_snappub_iammfa_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)["VolumeId"]
        snap = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
        ec2.modify_snapshot_attribute(
            SnapshotId=snap, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
        )
        iam.create_user(UserName="svc-ops")
        iam.create_login_profile(UserName="svc-ops", Password="Example-Passw0rd!")

        rep = audit_aws_ebsvol_snappub_iammfa_posture(ec2_client=ec2, iam_client=iam)
        assert rep["schema"] == "mmit.server.aws_ebsvol_snappub_iammfa_posture.v1"
        assert rep["volumes_checked"] >= 1
        assert rep["snapshots_checked"] >= 1
        assert rep["console_users_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert {"aws_ebs_volume_unencrypted", "aws_ebs_snapshot_public", "aws_iam_console_user_without_mfa"} <= types
        assert rep["grade"] == "F"


def test_moto_aws_ebsvol_snappub_iammfa_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=True)["VolumeId"]
        ec2.create_snapshot(VolumeId=vol)
        iam.create_user(UserName="svc-ops")
        iam.create_login_profile(UserName="svc-ops", Password="Example-Passw0rd!")
        serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="svc-ops-mfa")["VirtualMFADevice"]["SerialNumber"]
        iam.enable_mfa_device(UserName="svc-ops", SerialNumber=serial, AuthenticationCode1="123456", AuthenticationCode2="654321")
        iam.create_user(UserName="svc-api")

        rep = audit_aws_ebsvol_snappub_iammfa_posture(ec2_client=ec2, iam_client=iam)
        assert rep["console_users_checked"] == 1
        assert rep["findings"] == []
        assert rep["grade"] == "A"
