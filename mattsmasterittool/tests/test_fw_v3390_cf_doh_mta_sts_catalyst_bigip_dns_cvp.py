"""Tests for Firewall wave v3390 (FWV224A-FWV224D)."""
from __future__ import annotations

import asyncio
import json

from app.p4 import (
    fw_enterprise_bigip_dns_ns1_akamai_gslb_fw_auditor as fw_c,
    fw_enterprise_catalyst_apstra_netedit_fabric_ctrl_fw_auditor as fw_b,
    fw_enterprise_cf_doh_mta_sts_hygiene_fw_auditor as fw_a,
    fw_enterprise_cloudvision_extremecloud_campus_ctrl_fw_auditor as fw_d,
)


def test_fwv224a_cf_doh_mta_sts_offline():
    good = fw_a._evaluate_cf_doh_mta_sts({
        "domain": "example.com",
        "dnssec_ad": True,
        "txt_records": ["v=STSv1; id=2026122701;"],
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0
    assert good["sts_policy_id"] == "2026122701"

    bad = fw_a._evaluate_cf_doh_mta_sts({
        "domain": "example.com",
        "dnssec_ad": False,
        "txt_records": [],
    })
    assert bad["posture_grade"] in ("C", "D", "F")
    assert bad["finding_count"] == 2


def test_fwv224a_cf_doh_mta_sts_live_cloudflare():
    res = fw_a._evaluate_cf_doh_mta_sts({"domain": "cloudflare.com", "live": True})
    assert res["live_checked"] is True
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["sts_record_count"] == 1
    assert res["sts_policy_id"] != ""
    assert res["posture_grade"] == "A"


def test_fwv224b_fabric_ctrl_audit():
    good = fw_b._evaluate_fabric_ctrl({
        "controller": "catalyst_center",
        "southbound_acl_strict": True,
        "oob_mgmt_isolated": True,
        "telemetry_mtls_enforced": True,
        "northbound_api_restricted": True,
        "backup_target_isolated": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_fabric_ctrl({"controller": "juniper_apstra"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv224c_gslb_dns_audit():
    good = fw_c._evaluate_gslb_dns({
        "platform": "bigip_dns",
        "iquery_peer_allowlisted": True,
        "axfr_tsig_restricted": True,
        "dnssec_hsm_isolated": True,
        "mgmt_plane_isolated": True,
        "probe_acls_enforced": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_gslb_dns({"platform": "ns1"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv224d_campus_ctrl_audit():
    good = fw_d._evaluate_campus_ctrl({
        "vendor": "arista_cvp",
        "terminattr_mtls_enforced": True,
        "ztp_vlan_isolated": True,
        "cloud_egress_pinned": True,
        "change_api_isolated": True,
        "mgmt_lateral_blocked": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_campus_ctrl({"vendor": "extremecloud_iq"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3390_api_routes_registered(monkeypatch):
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

    r1 = asyncio.run(fw_a.api_audit_cf_doh_mta_sts(_FakeReq({"domain": "example.com", "dnssec_ad": True, "txt_records": ["v=STSv1; id=2026122701;"]})))
    assert json.loads(r1.body)["posture_grade"] == "A"
    r2 = asyncio.run(fw_b.api_audit_fabric_ctrl(_FakeReq({"controller": "aruba_netedit"})))
    assert json.loads(r2.body)["finding_count"] == 5
    r3 = asyncio.run(fw_c.api_audit_gslb_dns(_FakeReq({"platform": "akamai_edge_dns"})))
    assert json.loads(r3.body)["finding_count"] == 5
    r4 = asyncio.run(fw_d.api_audit_campus_ctrl(_FakeReq({"vendor": "arista_cvp"})))
    assert json.loads(r4.body)["finding_count"] == 5
