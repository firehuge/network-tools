import pytest

from app.p4.patching import (
    audit_aws_ecs_taskdef_ecr_opensearch_posture,
    audit_ubuntu_server_fleet_lifecycle,
    fetch_ubuntu_release_lifecycle,
)


def test_live_ubuntu_release_lifecycle():
    res = fetch_ubuntu_release_lifecycle()
    assert res["schema"] == "mmit.server.ubuntu_release_lifecycle.v1"
    assert res["cycle_count"] >= 20
    assert "24.04" in res["lts_cycles"]


def test_ubuntu_server_fleet_lifecycle_scoring():
    by_cycle = {
        "24.04": {"cycle": "24.04", "lts": True, "eol": "2029-05-31", "eol_flag": False, "latest": "24.04.5"},
        "26.10": {"cycle": "26.10", "lts": False, "eol": "2027-07-15", "eol_flag": False, "latest": "26.10"},
        "20.04": {"cycle": "20.04", "lts": True, "eol": "2025-05-31", "eol_flag": False, "latest": "20.04.6"},
    }
    rep = audit_ubuntu_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "24.04.5"},
            {"host": "192.0.2.11", "installed_version": "24.04.2"},
            {"host": "192.0.2.12", "installed_version": "26.10"},
            {"host": "192.0.2.13", "installed_version": "20.04.6"},
            {"host": "192.0.2.14", "installed_version": "16.04.7"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.ubuntu_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "ubuntu_point_release_drift" in types
    assert "ubuntu_non_lts_interim_on_server" in types
    assert "ubuntu_eol_release" in types
    assert "ubuntu_eol_or_unknown_cycle" in types
    assert rep["grade"] == "F"


def test_moto_aws_ecstd_ecr_opensearch_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ecs = boto3.client("ecs", region_name="us-east-1")
        ecr = boto3.client("ecr", region_name="us-east-1")
        os_c = boto3.client("opensearch", region_name="us-east-1")

        ecs.register_task_definition(
            family="srv-td-open",
            containerDefinitions=[{
                "name": "web",
                "image": "nginx:latest",
                "memory": 256,
                "privileged": True,
                "readonlyRootFilesystem": False,
            }],
        )
        ecr.create_repository(
            repositoryName="srv-repo-open",
            imageTagMutability="MUTABLE",
            imageScanningConfiguration={"scanOnPush": False},
        )
        os_c.create_domain(DomainName="srv-os-open")

        rep = audit_aws_ecs_taskdef_ecr_opensearch_posture(
            ecs_client=ecs,
            ecr_client=ecr,
            opensearch_client=os_c,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ecstd_ecr_opensearch_posture.v1"
        assert rep["task_defs_checked"] == 1
        assert rep["repos_checked"] == 1
        assert rep["domains_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ecs_container_privileged" in types
        assert "aws_ecs_container_writable_rootfs" in types
        assert "aws_ecs_container_missing_log_config" in types
        assert "aws_ecr_mutable_image_tags" in types
        assert "aws_ecr_scan_on_push_disabled" in types
        assert "aws_opensearch_no_at_rest_encryption" in types
        assert "aws_opensearch_no_node_to_node_encryption" in types
        assert "aws_opensearch_https_not_enforced" in types
        assert rep["score"] == 0


def test_moto_aws_ecstd_ecr_opensearch_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ecs = boto3.client("ecs", region_name="us-east-1")
        ecr = boto3.client("ecr", region_name="us-east-1")
        os_c = boto3.client("opensearch", region_name="us-east-1")

        ecs.register_task_definition(
            family="srv-td-hardened",
            containerDefinitions=[{
                "name": "web",
                "image": "nginx:1.27",
                "memory": 256,
                "privileged": False,
                "readonlyRootFilesystem": True,
                "logConfiguration": {"logDriver": "awslogs"},
            }],
        )
        ecr.create_repository(
            repositoryName="srv-repo-hardened",
            imageTagMutability="IMMUTABLE",
            imageScanningConfiguration={"scanOnPush": True},
        )
        os_c.create_domain(
            DomainName="srv-os-hardened",
            EncryptionAtRestOptions={"Enabled": True},
            NodeToNodeEncryptionOptions={"Enabled": True},
            DomainEndpointOptions={
                "EnforceHTTPS": True,
                "TLSSecurityPolicy": "Policy-Min-TLS-1-2-2019-07",
            },
        )

        rep = audit_aws_ecs_taskdef_ecr_opensearch_posture(
            ecs_client=ecs,
            ecr_client=ecr,
            opensearch_client=os_c,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
