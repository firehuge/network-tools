"""v3490: Live zero-key GitHub Releases server binary auditor + Moto AWS VPC Flow Logs/Default SG/EIP gate."""

import pytest

from app.p4.sbom import (
    audit_aws_vpc_flowlogs_default_sg_server_posture,
    audit_server_github_binary_releases_drift,
    fetch_github_latest_server_release,
)


def test_github_release_validation_rejects_bad_repo():
    with pytest.raises(ValueError):
        fetch_github_latest_server_release("../evil", "prometheus")
    with pytest.raises(ValueError):
        fetch_github_latest_server_release("prometheus", "bad/repo")


def test_github_release_live_zero_key_fetch_prometheus():
    meta = fetch_github_latest_server_release("prometheus", "prometheus")
    assert meta["schema"] == "mmit.server.github_release_metadata.v1"
    assert meta["repository"] == "prometheus/prometheus"
    assert meta["tag_name"].startswith("v")
    assert meta["asset_count"] >= 1


def test_github_binary_releases_drift_scoring():
    upstream = {
        "prometheus/prometheus": {"tag_name": "v3.17.0"},
        "traefik/traefik": {"tag_name": "v3.4.0"},
    }
    res = audit_server_github_binary_releases_drift(
        [
            {"host": "192.0.2.120", "repository": "prometheus/prometheus", "version": "3.17.0"},
            {"host": "192.0.2.121", "repository": "prometheus/prometheus", "version": "2.55.1"},
            {"host": "192.0.2.122", "repository": "traefik/traefik", "version": "3.3.0"},
            {"host": "192.0.2.123", "repository": "envoyproxy/envoy", "version": "1.31.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.github_binary_releases_drift.v1"
    assert res["binaries_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "major_github_binary_release_drift",
        "minor_or_patch_github_binary_release_drift",
        "github_release_metadata_missing",
    }


def test_moto_aws_vpc_flowlogs_default_sg_and_eip_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")

        # Create a VPC (no flow logs, default SG has default rules) + 1 unassociated EIP
        ec2.create_vpc(CidrBlock="10.200.0.0/16")
        ec2.allocate_address(Domain="vpc")

        report = audit_aws_vpc_flowlogs_default_sg_server_posture(ec2_client=ec2, region="us-east-1")
        assert report["schema"] == "mmit.server.aws_vpc_flowlogs_default_sg_posture.v1"
        assert report["vpcs_checked"] >= 1
        assert report["default_sgs_checked"] >= 1
        assert report["eips_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_vpc_flow_logs_disabled",
            "aws_default_security_group_allows_traffic",
            "aws_unassociated_elastic_ip",
        }
        assert report["grade"] == "F"
