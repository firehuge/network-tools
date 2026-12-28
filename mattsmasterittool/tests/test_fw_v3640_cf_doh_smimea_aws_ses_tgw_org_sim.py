"""Tests for Firewall v3640 (FWV249A-FWV249D):
- FWV249A: Live Cloudflare DoH SMIMEA (RFC 8162) DANE-for-S/MIME Auditor
- FWV249B: Moto sandbox AWS SES Identity DKIM Perimeter Auditor
- FWV249C: Moto sandbox AWS EC2 Transit Gateway Auto-Accept Auditor
- FWV249D: Moto sandbox AWS Organizations SCP Guardrail Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_org_scp_guardrail_sim as fw249d,
    fw_enterprise_aws_ses_dkim_perimeter_sim as fw249b,
    fw_enterprise_aws_tgw_auto_accept_sim as fw249c,
    fw_enterprise_cf_doh_smimea_email_audit as fw249a,
)


class _DummyReq:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    async def json(self) -> dict[str, Any]:
        return self._body


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fw249a_cf_doh_smimea_live_and_unsigned(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    bad = fw249a.evaluate_smimea_records(
        "example.com",
        {"AD": False, "Answer": [{"type": 53, "data": "3 0 1 AABBCCDD"}]},
    )
    assert bad["severity"] == "high"
    assert "SMIMEA_UNSIGNED_ZONE" in fw249a.render_markdown(bad)

    resp = asyncio.run(
        fw249a.api_audit_cf_doh_smimea(_DummyReq({"qname": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw249a.fetch_cf_doh_smimea("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw249a.evaluate_smimea_records("cloudflare.com", live["payload"])
        assert ev["dnssec_ad"] is True
    except OSError:
        pytest.skip("Offline environment")


def test_fw249b_ses_dkim_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ses = boto3.client("ses", region_name="us-east-1")
        ses.verify_domain_identity(Domain="example.com")
        rep = fw249b.collect_ses_from_boto3(ses, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["identities_audited"] == 1
        assert rep["severity"] == "pass"

    bad = fw249b.audit_ses_dkim_posture(
        {"example.org": {"DkimEnabled": False, "DkimVerificationStatus": "Pending"}},
        region="us-east-1",
    )
    assert bad["severity"] == "high"
    assert bad["dkim_disabled_identities"] == 1
    assert "SES_DKIM_DISABLED" in fw249b.render_markdown(bad)

    resp = asyncio.run(
        fw249b.api_audit_ses_dkim(
            _DummyReq({"region": "us-east-1", "dkim_attributes": {"example.org": {"DkimEnabled": False, "DkimVerificationStatus": "Pending"}}})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "high"


def test_fw249c_tgw_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_transit_gateway(
            Description="fw-tgw",
            Options={"AutoAcceptSharedAttachments": "enable", "DefaultRouteTableAssociation": "enable"},
        )
        rep = fw249c.collect_tgw_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["auto_accept_tgws"] == 1
        assert rep["default_assoc_tgws"] == 1
        assert "TGW_AUTO_ACCEPT_SHARED_ATTACHMENTS" in fw249c.render_markdown(rep)

    resp = asyncio.run(
        fw249c.api_audit_tgw(
            _DummyReq({"region": "us-east-1", "transit_gateways": [{"TransitGatewayId": "tgw-1", "Options": {"AutoAcceptSharedAttachments": "disable", "DefaultRouteTableAssociation": "disable"}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw249d_org_scp_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        org = boto3.client("organizations", region_name="us-east-1")
        org.create_organization(FeatureSet="ALL")
        rep = fw249d.collect_org_from_boto3(org)
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["scp_disabled_roots"] == 1
        assert "AWS_ORG_SCP_NOT_ENABLED" in fw249d.render_markdown(rep)

    resp = asyncio.run(
        fw249d.api_audit_org_scp(
            _DummyReq({"roots": [{"Id": "r-1234", "PolicyTypes": [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}]}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
