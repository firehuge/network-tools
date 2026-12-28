import pytest

from app.p4.patching import (
    audit_aws_ebs_default_eks_aurora_posture,
    audit_python_server_fleet_lifecycle,
    fetch_python_peps_release_cycle,
)


def test_live_python_peps_release_cycle():
    res = fetch_python_peps_release_cycle()
    assert res["schema"] == "mmit.server.python_peps_release_cycle.v1"
    assert res["series_count"] >= 10
    assert len(res["bugfix_series"]) >= 1
    assert len(res["security_series"]) >= 1


def test_python_server_fleet_lifecycle_scoring():
    by_series = {
        "3.15": {"series": "3.15", "status": "bugfix", "end_of_life": "2031-10"},
        "3.12": {"series": "3.12", "status": "security", "end_of_life": "2028-10"},
        "3.16": {"series": "3.16", "status": "feature", "end_of_life": "2032-10"},
        "3.9": {"series": "3.9", "status": "end-of-life", "end_of_life": "2025-10"},
    }
    rep = audit_python_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "3.15.3"},
            {"host": "192.0.2.11", "installed_version": "3.12.9"},
            {"host": "192.0.2.12", "installed_version": "3.16.0a1"},
            {"host": "192.0.2.13", "installed_version": "3.9.21"},
            {"host": "192.0.2.14", "installed_version": "2.7.18"},
        ],
        by_series=by_series,
    )
    assert rep["schema"] == "mmit.server.python_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "python_security_only_series" in types
    assert "python_prerelease_in_production" in types
    assert "python_eol_series" in types
    assert "python_eol_or_unknown_series" in types
    assert rep["grade"] == "F"


def test_moto_aws_ebsdflt_eks_aurora_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        eks = boto3.client("eks", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        eks.create_cluster(
            name="srv-eks-open",
            roleArn="arn:aws:iam::123456789012:role/srv-eks",
            resourcesVpcConfig={
                "subnetIds": ["subnet-1", "subnet-2"],
                "endpointPublicAccess": True,
                "publicAccessCidrs": ["0.0.0.0/0"],
            },
        )
        rds.create_db_cluster(
            DBClusterIdentifier="srv-aur-open",
            Engine="aurora-postgresql",
            MasterUsername="adminuser",
            MasterUserPassword="Str0ngPassword!2026",
            StorageEncrypted=False,
            DeletionProtection=False,
            BackupRetentionPeriod=1,
        )

        rep = audit_aws_ebs_default_eks_aurora_posture(
            ec2_client=ec2,
            eks_client=eks,
            rds_client=rds,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ebsdflt_eks_aurora_posture.v1"
        assert rep["ebs_default_encryption"] is False
        assert rep["eks_clusters_checked"] == 1
        assert rep["aurora_clusters_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ec2_ebs_default_encryption_disabled" in types
        assert "aws_eks_public_endpoint_unrestricted" in types
        assert "aws_eks_control_plane_logging_incomplete" in types
        assert "aws_eks_secrets_encryption_disabled" in types
        assert "aws_aurora_cluster_not_encrypted" in types
        assert "aws_aurora_deletion_protection_disabled" in types
        assert "aws_aurora_short_backup_retention" in types
        assert rep["score"] == 0


def test_moto_aws_ebsdflt_eks_aurora_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        eks = boto3.client("eks", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        ec2.enable_ebs_encryption_by_default()
        eks.create_cluster(
            name="srv-eks-hardened",
            roleArn="arn:aws:iam::123456789012:role/srv-eks",
            resourcesVpcConfig={
                "subnetIds": ["subnet-1", "subnet-2"],
                "endpointPublicAccess": False,
                "endpointPrivateAccess": True,
            },
            logging={"clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]},
            encryptionConfig=[{
                "resources": ["secrets"],
                "provider": {"keyArn": "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"},
            }],
        )
        rds.create_db_cluster(
            DBClusterIdentifier="srv-aur-hardened",
            Engine="aurora-postgresql",
            MasterUsername="adminuser",
            MasterUserPassword="Str0ngPassword!2026",
            StorageEncrypted=True,
            DeletionProtection=True,
            BackupRetentionPeriod=14,
        )

        rep = audit_aws_ebs_default_eks_aurora_posture(
            ec2_client=ec2,
            eks_client=eks,
            rds_client=rds,
            region="us-east-1",
        )
        assert rep["ebs_default_encryption"] is True
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
