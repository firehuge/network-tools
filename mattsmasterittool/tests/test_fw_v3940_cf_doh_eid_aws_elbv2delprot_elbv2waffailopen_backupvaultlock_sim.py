"""Tests for Firewall v3940 (FWV279A-FWV279D): live CF DoH EID + Moto sandbox AWS ELBv2 deletion protection, ELBv2 WAF fail-open, Backup vault lock."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_backup_vault_lock_sim as mod_bak,
    fw_enterprise_aws_elbv2_deletion_protection_sim as mod_del,
    fw_enterprise_aws_elbv2_waf_fail_open_sim as mod_waf,
    fw_enterprise_cf_doh_eid_audit as mod_eid,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_eid, mod_del, mod_waf, mod_bak):
        mod.register(app)
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        stub = types.ModuleType("app.p4.apiq")
        stub.authenticate = lambda req, scope: {"sub": "tester", "scope": scope}  # type: ignore[attr-defined]
        stub.allowed_orgs = lambda tok: ["org-1"]  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
    return TestClient(app)


def _lb_fixture():
    import boto3

    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
    s1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
    s2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
    return boto3.client("elbv2", region_name="us-east-1"), [s1, s2]


def test_cf_doh_eid_live_and_evaluator() -> None:
    rep = mod_eid.audit_domains_eid(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["eid_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_eid.evaluate_eid_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 31, "data": "aabb"}]},
    )
    assert flagged["eid_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_elbv2_deletion_protection_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")

    with moto.mock_aws():
        elb, subnets = _lb_fixture()
        protected = elb.create_load_balancer(Name="alb-protected", Subnets=subnets, Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elb.modify_load_balancer_attributes(LoadBalancerArn=protected, Attributes=[{"Key": "deletion_protection.enabled", "Value": "true"}])
        elb.create_load_balancer(Name="alb-open", Subnets=subnets, Type="application")
        rep = mod_del.audit_aws_elbv2_deletion_protection(elb)
        assert rep["mode"] == "sandbox"
        assert rep["load_balancer_count"] == 2
        assert rep["unprotected_count"] == 1
        by_name = {r["load_balancer"]: r for r in rep["results"]}
        assert by_name["alb-protected"]["risk_level"] == "pass"
        assert by_name["alb-open"]["risk_level"] == "medium"


def test_aws_elbv2_waf_fail_open_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")

    with moto.mock_aws():
        elb, subnets = _lb_fixture()
        opened = elb.create_load_balancer(Name="alb-fail-open", Subnets=subnets, Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elb.modify_load_balancer_attributes(LoadBalancerArn=opened, Attributes=[{"Key": "waf.fail_open.enabled", "Value": "true"}])
        elb.create_load_balancer(Name="alb-closed", Subnets=subnets, Type="application")
        elb.create_load_balancer(Name="nlb-skip", Subnets=subnets, Type="network")
        rep = mod_waf.audit_aws_elbv2_waf_fail_open(elb)
        assert rep["mode"] == "sandbox"
        assert rep["load_balancer_count"] == 2
        assert rep["fail_open_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["load_balancer"]: r for r in rep["results"]}
        assert by_name["alb-closed"]["risk_level"] == "pass"


def test_aws_backup_vault_lock_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        backup = boto3.client("backup", region_name="us-east-1")
        backup.create_backup_vault(BackupVaultName="vault-locked")
        backup.put_backup_vault_lock_configuration(BackupVaultName="vault-locked", MinRetentionDays=7)
        backup.create_backup_vault(BackupVaultName="vault-open")
        rep = mod_bak.audit_aws_backup_vault_lock(backup)
        assert rep["mode"] == "sandbox"
        assert rep["vault_count"] == 2
        assert rep["unlocked_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["vault_name"]: r for r in rep["results"]}
        assert by_name["vault-locked"]["locked"] is True
        assert by_name["vault-locked"]["min_retention_days"] == 7
        assert by_name["vault-locked"]["risk_level"] == "pass"
        assert by_name["vault-open"]["risk_level"] == "high"


def test_v3940_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-eid/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-elbv2-deletion-protection/audit", json={"load_balancers": [{"LoadBalancerName": "alb", "Type": "application", "Attributes": []}]})
    assert r2.status_code == 200 and r2.json()["unprotected_count"] == 1
    r3 = client.post("/api/v1/network/aws-elbv2-waf-fail-open/audit", json={"load_balancers": [{"LoadBalancerName": "alb", "Type": "application", "Attributes": [{"Key": "waf.fail_open.enabled", "Value": "true"}]}]})
    assert r3.status_code == 200 and r3.json()["high_risk_count"] == 1
    r4 = client.post("/api/v1/network/aws-backup-vault-lock/audit", json={"vaults": [{"BackupVaultName": "v", "Locked": False}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-eid/report.md",
        "/network/aws-elbv2-deletion-protection/report.md",
        "/network/aws-elbv2-waf-fail-open/report.md",
        "/network/aws-backup-vault-lock/report.md",
    ):
        assert client.get(md_path).status_code == 200
