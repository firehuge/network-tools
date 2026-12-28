"""Tests for Firewall v3620 (FWV247A-FWV247D):
- FWV247A: Live Cloudflare DoH CDNSKEY (RFC 7344) Child-DNSKEY Auditor
- FWV247B: Moto sandbox AWS RAM External-Principal Share Auditor
- FWV247C: Moto sandbox AWS GuardDuty Detector Perimeter Auditor
- FWV247D: Moto sandbox AWS Config Recorder Coverage Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_config_recorder_sim as fw247d,
    fw_enterprise_aws_guardduty_detector_sim as fw247c,
    fw_enterprise_aws_ram_external_share_sim as fw247b,
    fw_enterprise_cf_doh_cdnskey_dnssec_audit as fw247a,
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


def test_fw247a_cf_doh_cdnskey_live_and_weak(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    weak = fw247a.evaluate_cdnskey_records(
        "example.com",
        {"AD": False, "Answer": [{"type": 60, "data": "256 3 5 AABBCCDD"}]},
    )
    assert weak["severity"] == "high"
    assert weak["weak_alg_records"] == 1
    assert weak["non_ksk_records"] == 1
    assert "CDNSKEY_WEAK_ALGORITHM" in fw247a.render_markdown(weak)

    resp = asyncio.run(
        fw247a.api_audit_cf_doh_cdnskey(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw247a.fetch_cf_doh_cdnskey("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw247a.evaluate_cdnskey_records("cloudflare.com", live["payload"])
        assert ev["dnssec_ad"] is True
        assert ev["weak_alg_records"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw247b_ram_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ram = boto3.client("ram", region_name="us-east-1")
        ram.create_resource_share(name="fw-share", allowExternalPrincipals=True)
        rep = fw247b.collect_ram_from_boto3(ram, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["external_principal_shares"] == 1
        assert "RAM_EXTERNAL_PRINCIPALS_ALLOWED" in fw247b.render_markdown(rep)

    resp = asyncio.run(
        fw247b.api_audit_ram_shares(
            _DummyReq({"region": "us-east-1", "shares": [{"name": "ok", "status": "ACTIVE", "allowExternalPrincipals": False}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw247c_guardduty_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        gd = boto3.client("guardduty", region_name="us-east-1")
        gd.create_detector(Enable=False)
        rep = fw247c.collect_guardduty_from_boto3(gd, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["disabled_detectors"] == 1
        assert rep["slow_publish_detectors"] == 1
        assert "GUARDDUTY_DETECTOR_DISABLED" in fw247c.render_markdown(rep)

    resp = asyncio.run(
        fw247c.api_audit_guardduty(
            _DummyReq({"region": "us-east-1", "detectors": [{"DetectorId": "d1", "Status": "ENABLED", "FindingPublishingFrequency": "FIFTEEN_MINUTES"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw247d_config_recorder_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        cfg = boto3.client("config", region_name="us-east-1")
        cfg.put_configuration_recorder(
            ConfigurationRecorder={
                "name": "default",
                "roleARN": "arn:aws:iam::123456789012:role/cfg-role",
                "recordingGroup": {
                    "allSupported": False,
                    "includeGlobalResourceTypes": False,
                    "resourceTypes": ["AWS::EC2::SecurityGroup"],
                },
            }
        )
        rep = fw247d.collect_config_from_boto3(cfg, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["stopped_recorders"] == 1
        assert rep["partial_scope_recorders"] == 1
        assert "AWS_CONFIG_RECORDER_STOPPED" in fw247d.render_markdown(rep)

    resp = asyncio.run(
        fw247d.api_audit_config_recorders(
            _DummyReq({"region": "us-east-1", "recorders": [{"name": "default", "recording": True, "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
