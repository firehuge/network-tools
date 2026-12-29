"""Tests for Firewall v3920 (FWV277A-FWV277D): live CF DoH MR + Moto sandbox AWS Service Catalog, Budgets, ELBv2 desync."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_budgets_notifications_sim as mod_bud,
    fw_enterprise_aws_elbv2_desync_sim as mod_elb,
    fw_enterprise_aws_servicecatalog_share_sim as mod_sc,
    fw_enterprise_cf_doh_mr_audit as mod_mr,
)

ACCOUNT = "123456789012"


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_mr, mod_sc, mod_bud, mod_elb):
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


def test_cf_doh_mr_live_and_evaluator() -> None:
    rep = mod_mr.audit_domains_mr(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["mr_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_mr.evaluate_mr_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 9, "data": "renamed.example.org."}]},
    )
    assert flagged["mr_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_servicecatalog_share_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sc = boto3.client("servicecatalog", region_name="us-east-1")
        p1 = sc.create_portfolio(DisplayName="pf-shared", ProviderName="platform")["PortfolioDetail"]["Id"]
        sc.create_portfolio_share(PortfolioId=p1, AccountId="123456789012")
        p2 = sc.create_portfolio(DisplayName="pf-org", ProviderName="platform")["PortfolioDetail"]["Id"]
        sc.create_portfolio_share(PortfolioId=p2, OrganizationNode={"Type": "ORGANIZATION", "Value": "o-exampleorgid"})
        sc.create_portfolio(DisplayName="pf-private", ProviderName="platform")
        rep = mod_sc.audit_aws_servicecatalog_portfolios(sc)
        assert rep["mode"] == "sandbox"
        assert rep["portfolio_count"] == 3
        assert rep["account_shared_count"] == 1
        by_name = {r["portfolio_name"]: r for r in rep["results"]}
        assert by_name["pf-shared"]["shared_accounts"] == ["123456789012"]
        assert by_name["pf-org"]["org_share_count"] == 1
        assert by_name["pf-org"]["risk_level"] == "pass"
        assert by_name["pf-private"]["risk_level"] == "pass"


def test_aws_budgets_notifications_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        bud = boto3.client("budgets", region_name="us-east-1")
        bud.create_budget(
            AccountId=ACCOUNT,
            Budget={"BudgetName": "with-alerts", "BudgetLimit": {"Amount": "100", "Unit": "USD"}, "TimeUnit": "MONTHLY", "BudgetType": "COST"},
            NotificationsWithSubscribers=[{"Notification": {"NotificationType": "ACTUAL", "ComparisonOperator": "GREATER_THAN", "Threshold": 80}, "Subscribers": [{"SubscriptionType": "EMAIL", "Address": "ops@example.org"}]}],
        )
        bud.create_budget(
            AccountId=ACCOUNT,
            Budget={"BudgetName": "no-alerts", "BudgetLimit": {"Amount": "100", "Unit": "USD"}, "TimeUnit": "MONTHLY", "BudgetType": "COST"},
        )
        rep = mod_bud.audit_aws_budgets(bud, ACCOUNT)
        assert rep["mode"] == "sandbox"
        assert rep["budget_count"] == 2
        assert rep["no_notification_count"] == 1
        by_name = {r["budget_name"]: r for r in rep["results"]}
        assert by_name["with-alerts"]["risk_level"] == "pass"
        assert by_name["no-alerts"]["risk_level"] == "medium"


def test_aws_elbv2_desync_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        elb = boto3.client("elbv2", region_name="us-east-1")
        strict = elb.create_load_balancer(Name="alb-strict", Subnets=[s1, s2], Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elb.modify_load_balancer_attributes(LoadBalancerArn=strict, Attributes=[{"Key": "routing.http.desync_mitigation_mode", "Value": "strictest"}])
        monitor = elb.create_load_balancer(Name="alb-monitor", Subnets=[s1, s2], Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elb.modify_load_balancer_attributes(LoadBalancerArn=monitor, Attributes=[{"Key": "routing.http.desync_mitigation_mode", "Value": "monitor"}])
        rep = mod_elb.audit_aws_elbv2_desync(elb)
        assert rep["mode"] == "sandbox"
        assert rep["load_balancer_count"] == 2
        assert rep["monitor_mode_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["load_balancer"]: r for r in rep["results"]}
        assert by_name["alb-strict"]["desync_mitigation_mode"] == "strictest"
        assert by_name["alb-monitor"]["desync_mitigation_mode"] == "monitor"


def test_v3920_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-mr/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-servicecatalog-share/audit", json={"portfolios": [{"DisplayName": "pf", "AccountShares": [{"PrincipalId": "123456789012"}]}]})
    assert r2.status_code == 200 and r2.json()["account_shared_count"] == 1
    r3 = client.post("/api/v1/network/aws-budgets-notifications/audit", json={"budgets": [{"BudgetName": "b1", "Notifications": []}]})
    assert r3.status_code == 200 and r3.json()["no_notification_count"] == 1
    r4 = client.post("/api/v1/network/aws-elbv2-desync/audit", json={"load_balancers": [{"LoadBalancerName": "alb", "Type": "application", "Attributes": [{"Key": "routing.http.desync_mitigation_mode", "Value": "monitor"}]}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-mr/report.md",
        "/network/aws-servicecatalog-share/report.md",
        "/network/aws-budgets-notifications/report.md",
        "/network/aws-elbv2-desync/report.md",
    ):
        assert client.get(md_path).status_code == 200
