"""Tests for Firewall v3810 (FWV266A-FWV266D): live CF DoH GPOS + Moto sandbox AWS RDS-PG/EBS-CMK/Route53-CAA."""
from __future__ import annotations

import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_ebs_kms_cmk_sim as mod_cmk,
    fw_enterprise_aws_rds_param_group_tls_sim as mod_rdspg,
    fw_enterprise_aws_route53_caa_dns_sim as mod_r53,
    fw_enterprise_cf_doh_gpos_audit as mod_gpos,
)


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"org_ids": [1], "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"org_ids": [1], "scope": scope},
                allowed_orgs=lambda tok: [1],
            ),
        )


def test_cf_doh_gpos_live_and_eval() -> None:
    live = mod_gpos.audit_cf_doh_gpos(["cloudflare.com"])
    assert live["domain_count"] == 1
    assert live["results"][0]["http_status"] == 200
    assert live["results"][0]["dns_status"] == 0
    assert live["results"][0]["dnssec_ad"] is True
    assert live["results"][0]["risk_level"] == "pass"

    leak = mod_gpos.evaluate_gpos_response(
        "dc.example.org",
        200,
        {"Status": 0, "AD": True, "Answer": [{"type": 27, "data": '"-77.0365" "38.8977" "17.0"'}]},
    )
    assert leak["exposed_gpos_count"] == 1
    assert leak["high_precision_count"] == 1
    assert leak["risk_level"] == "high"


def test_aws_rds_param_group_tls_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        rds.create_db_parameter_group(DBParameterGroupName="pg-bad-tls", DBParameterGroupFamily="postgres16", Description="bad")
        rds.modify_db_parameter_group(
            DBParameterGroupName="pg-bad-tls",
            Parameters=[{"ParameterName": "rds.force_ssl", "ParameterValue": "0", "ApplyMethod": "immediate"}],
        )
        rds.create_db_parameter_group(DBParameterGroupName="pg-good-tls", DBParameterGroupFamily="postgres16", Description="good")
        rds.modify_db_parameter_group(
            DBParameterGroupName="pg-good-tls",
            Parameters=[
                {"ParameterName": "rds.force_ssl", "ParameterValue": "1", "ApplyMethod": "immediate"},
                {"ParameterName": "log_connections", "ParameterValue": "1", "ApplyMethod": "immediate"},
            ],
        )
        rep = mod_rdspg.audit_aws_rds_param_groups(rds, group_names=["pg-bad-tls", "pg-good-tls"])
        assert rep["mode"] == "sandbox"
        assert rep["parameter_group_count"] == 2
        assert rep["tls_disabled_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_ec2_ebs_kms_cmk_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")
        cmk_arn = kms.create_key(Description="ebs-cmk")["KeyMetadata"]["Arn"]
        v_cmk = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, VolumeType="gp3", Encrypted=True, KmsKeyId=cmk_arn)["VolumeId"]
        v_plain = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, VolumeType="gp3", Encrypted=False)["VolumeId"]
        rep = mod_cmk.audit_aws_ec2_ebs_kms_cmk(ec2, kms, volume_ids=[v_cmk, v_plain])
        assert rep["mode"] == "sandbox"
        assert rep["volume_count"] == 2
        assert rep["cmk_protected_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_route53_caa_dmarc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        r53 = boto3.client("route53", region_name="us-east-1")
        z_good = r53.create_hosted_zone(Name="good.example.org", CallerReference="z1")["HostedZone"]["Id"]
        r53.change_resource_record_sets(
            HostedZoneId=z_good,
            ChangeBatch={
                "Changes": [
                    {"Action": "CREATE", "ResourceRecordSet": {"Name": "good.example.org.", "Type": "CAA", "TTL": 300, "ResourceRecords": [{"Value": '0 issue "letsencrypt.org"'}]}},
                    {"Action": "CREATE", "ResourceRecordSet": {"Name": "_dmarc.good.example.org.", "Type": "TXT", "TTL": 300, "ResourceRecords": [{"Value": '"v=DMARC1; p=reject"'}]}},
                ]
            },
        )
        r53.create_hosted_zone(Name="bare.example.net", CallerReference="z2")
        rep = mod_r53.audit_aws_route53_caa_dmarc(r53)
        assert rep["mode"] == "sandbox"
        assert rep["zone_count"] == 2
        assert rep["missing_caa_count"] == 1
        assert rep["missing_dmarc_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3810_routes_and_exports(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    app = FastAPI()
    for mod in (mod_gpos, mod_rdspg, mod_cmk, mod_r53):
        mod.register(app)
    client = TestClient(app)

    assert client.post("/api/v1/network/aws-rds-param-group-tls/audit", json={"parameter_groups": []}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-ebs-kms-cmk/audit", json={"volumes": []}).status_code == 200
    assert client.post("/api/v1/network/aws-route53-caa-dmarc/audit", json={"zones": []}).status_code == 200
    for path in (
        "/network/cf-doh-gpos/export.md",
        "/network/aws-rds-param-group-tls/export.md",
        "/network/aws-ec2-ebs-kms-cmk/export.md",
        "/network/aws-route53-caa-dmarc/export.md",
    ):
        r = client.get(path)
        assert r.status_code == 200
        assert r.text.startswith("# ")
