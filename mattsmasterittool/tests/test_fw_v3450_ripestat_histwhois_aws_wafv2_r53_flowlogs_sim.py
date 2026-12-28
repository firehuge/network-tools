"""Unit, live zero-key API, and live Moto AWS sandbox-emulator tests for Firewall wave v3450 (FWV230A-FWV230D)."""
from __future__ import annotations

import asyncio
import json

import boto3
from moto import mock_aws

from app.p4 import fw_enterprise_ripestat_historical_whois_asn_lineage_fw_auditor as fw_a
from app.p4 import fw_enterprise_aws_wafv2_webacl_sandbox_sim_fw_auditor as fw_b
from app.p4 import fw_enterprise_aws_route53_zone_dnssec_sandbox_sim_fw_auditor as fw_c
from app.p4 import fw_enterprise_aws_vpc_flowlogs_default_sg_sandbox_sim_fw_auditor as fw_d


def test_fwv230a_live_ripestat_historical_whois():
    live = fw_a.fetch_ripestat_historical_whois("AS13335")
    assert live["asn"] == "AS13335"
    assert live["status"] == "ok"
    assert live["object_count"] >= 1
    assert live["num_versions"] >= 1

    res = fw_a._evaluate_historical_whois({"asn": "AS13335", "live_fetch": True})
    assert res["posture_grade"] == "A"
    assert res["finding_count"] == 0


def test_fwv230b_live_moto_aws_wafv2_sandbox():
    with mock_aws():
        waf = boto3.client("wafv2", region_name="us-east-1")
        waf.create_web_acl(
            Name="sandbox-empty-acl",
            Scope="REGIONAL",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "sandboxEmpty",
            },
            Rules=[],
        )
        res = fw_b._evaluate_aws_wafv2({"region": "us-east-1", "scope": "REGIONAL", "target_mode": "sandbox"}, client=waf)
        assert res["target_mode"] == "sandbox"
        assert res["web_acl_count"] == 1
        assert res["empty_rule_acl_count"] == 1
        assert res["metrics_disabled_count"] == 1
        assert res["finding_count"] == 3
        assert res["posture_grade"] == "D"


def test_fwv230c_live_moto_aws_route53_sandbox():
    with mock_aws():
        r53 = boto3.client("route53", region_name="us-east-1")
        z = r53.create_hosted_zone(Name="example.org", CallerReference="sandbox-ref-1")
        zid = z["HostedZone"]["Id"]
        res_bad = fw_c._evaluate_aws_route53({"target_mode": "sandbox"}, client=r53)
        assert res_bad["hosted_zone_count"] == 1
        assert res_bad["public_zone_count"] == 1
        assert res_bad["zones_missing_caa"] == 1
        assert res_bad["posture_grade"] == "F"

        r53.change_resource_record_sets(
            HostedZoneId=zid,
            ChangeBatch={
                "Changes": [{
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "example.org.",
                        "Type": "CAA",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": '0 issue "digicert.com"'}],
                    },
                }]
            },
        )
        res_good = fw_c._evaluate_aws_route53({
            "target_mode": "sandbox",
            "dnssec_enabled": True,
            "query_logging_enabled": True,
            "resolver_dns_firewall_attached": True,
        }, client=r53)
        assert res_good["zones_missing_caa"] == 0
        assert res_good["posture_grade"] == "A"


def test_fwv230d_live_moto_aws_vpc_flowlogs_default_sg_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        res = fw_d._evaluate_aws_vpc_flowlogs({"region": "us-east-1", "target_mode": "sandbox"}, client=ec2)
        assert res["target_mode"] == "sandbox"
        assert res["vpc_count"] >= 1
        assert res["vpcs_without_flow_logs"] >= 1
        assert res["permissive_default_sgs"] >= 1
        assert res["finding_count"] >= 2


def test_fw_v3450_api_routes_registered(monkeypatch):
    import sys
    import types
    import app.p4 as p4_pkg

    if "app.p4.apiq" in sys.modules:
        real_apiq = sys.modules["app.p4.apiq"]
        monkeypatch.setattr(real_apiq, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(real_apiq, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
        monkeypatch.setattr(p4_pkg, "apiq", stub, raising=False)

    class _FakeReq:
        def __init__(self, body):
            self._body = body

        async def json(self):
            return self._body

    r1 = asyncio.run(fw_a.api_audit_ripestat_histwhois(_FakeReq({"asn": "AS64496", "object_count": 1, "num_versions": 3})))
    assert json.loads(r1.body)["posture_grade"] == "A"

    r2 = asyncio.run(fw_b.api_audit_aws_wafv2(_FakeReq({"web_acls": []})))
    assert json.loads(r2.body)["finding_count"] == 1

    r3 = asyncio.run(fw_c.api_audit_aws_route53(_FakeReq({"hosted_zones": []})))
    assert json.loads(r3.body)["finding_count"] == 4

    r4 = asyncio.run(fw_d.api_audit_aws_vpc_flowlogs(_FakeReq({"vpcs": ["vpc-1"], "flow_log_vpc_ids": ["vpc-1"], "default_sgs": []})))
    assert json.loads(r4.body)["posture_grade"] == "A"
