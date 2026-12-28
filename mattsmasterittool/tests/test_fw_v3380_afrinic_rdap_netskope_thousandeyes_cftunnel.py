"""Tests for Firewall wave v3380 (FWV223A-FWV223D)."""
from __future__ import annotations

import asyncio
import json

from app.p4 import (
    fw_enterprise_afrinic_rdap_asn_egress_fw_auditor as fw_a,
    fw_enterprise_cloudflare_tunnel_akamai_eaa_connector_fw_auditor as fw_d,
    fw_enterprise_netskope_cato_zpa_connector_fw_auditor as fw_b,
    fw_enterprise_thousandeyes_catchpoint_kentik_telemetry_fw_auditor as fw_c,
)


def test_fwv223a_afrinic_rdap_asn_offline():
    good = fw_a._evaluate_afrinic_rdap_asn({
        "asn": 37100,
        "org_name": "EXAMPLE-NET-AFRINIC",
        "statuses": ["active"],
        "roles": ["abuse", "technical"],
        "expected_org": "example-net",
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_a._evaluate_afrinic_rdap_asn({
        "asn": 37100,
        "org_name": "",
        "statuses": [],
        "roles": [],
        "expected_org": "example-net",
    })
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 4


def test_fwv223a_afrinic_rdap_asn_live():
    res = fw_a._evaluate_afrinic_rdap_asn({"asn": 37100, "live": True})
    assert res["live_checked"] is True
    assert res["http_status"] == 200
    assert res["handle"] == "AS37100"
    assert res["org_name"] != ""


def test_fwv223b_sse_connector_audit():
    good = fw_b._evaluate_sse_connector({
        "vendor": "netskope_npa",
        "zero_inbound_enforced": True,
        "egress_pop_pinned": True,
        "internal_acl_least_priv": True,
        "east_west_isolated": True,
        "ssh_admin_isolated": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_sse_connector({"vendor": "cato_sdp"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv223c_telemetry_probes_audit():
    good = fw_c._evaluate_telemetry_probes({
        "platform": "thousandeyes",
        "agent_egress_pinned": True,
        "flow_collector_allowlisted": True,
        "probe_vlan_isolated": True,
        "tls_export_enforced": True,
        "synth_creds_vaulted": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_telemetry_probes({"platform": "kentik"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv223d_outbound_tunnel_audit():
    good = fw_d._evaluate_outbound_tunnel({
        "connector": "cloudflared",
        "zero_public_nat": True,
        "edge_egress_pinned": True,
        "origin_bypass_blocked": True,
        "metrics_endpoint_local": True,
        "token_rotation_enforced": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_outbound_tunnel({"connector": "akamai_eaa"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3380_api_routes_registered(monkeypatch):
    # Patch the real apiq module: "from . import apiq" returns the package attribute
    # when an earlier test has already imported apiq, so a sys.modules stub is ignored.
    from app.p4 import apiq as real_apiq

    monkeypatch.setattr(real_apiq, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
    monkeypatch.setattr(real_apiq, "allowed_orgs", lambda tok: [1])

    class _FakeReq:
        def __init__(self, body):
            self._body = body

        async def json(self):
            return self._body

    r1 = asyncio.run(fw_a.api_audit_afrinic_rdap_asn(_FakeReq({"asn": 37100, "org_name": "EXAMPLE-NET", "statuses": ["active"], "roles": ["abuse"]})))
    assert json.loads(r1.body)["posture_grade"] == "A"
    r2 = asyncio.run(fw_b.api_audit_sse_connector(_FakeReq({"vendor": "zscaler_zpa"})))
    assert json.loads(r2.body)["finding_count"] == 5
    r3 = asyncio.run(fw_c.api_audit_telemetry_probes(_FakeReq({"platform": "catchpoint"})))
    assert json.loads(r3.body)["finding_count"] == 5
    r4 = asyncio.run(fw_d.api_audit_outbound_tunnel(_FakeReq({"connector": "twingate"})))
    assert json.loads(r4.body)["finding_count"] == 5
