"""Tests for Firewall wave v3410 (FWV226A-FWV226D)."""
from __future__ import annotations

import asyncio
import json
import sys
import types

from app.p4 import (
    fw_enterprise_cf_doh_https_svcb_hygiene_fw_auditor as fw_a,
    fw_enterprise_fortianalyzer_cortex_datalake_log_fw_auditor as fw_b,
    fw_enterprise_magic_transit_prolexic_defensepro_ddos_fw_auditor as fw_c,
    fw_enterprise_ucs_oneview_openmanage_chassis_mgmt_fw_auditor as fw_d,
)


def test_fwv226a_cf_doh_https_svcb_offline():
    good = fw_a._evaluate_cf_doh_https_svcb({
        "domain": "example.com",
        "dnssec_ad": True,
        "records": ["1 . alpn=h3,h2 ipv4hint=192.0.2.10"],
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0
    assert good["advertises_h3"] is True

    bad = fw_a._evaluate_cf_doh_https_svcb({
        "domain": "example.com",
        "dnssec_ad": False,
        "records": [],
    })
    assert bad["posture_grade"] in ("C", "D", "F")
    assert bad["finding_count"] == 2


def test_fwv226a_cf_doh_https_svcb_live_cloudflare():
    res = fw_a._evaluate_cf_doh_https_svcb({"domain": "cloudflare.com", "live": True})
    assert res["live_checked"] is True
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["https_record_count"] >= 1
    assert res["advertises_h3"] is True
    assert res["posture_grade"] == "A"


def test_fwv226b_log_collector_audit():
    good = fw_b._evaluate_log_collector({
        "collector": "fortianalyzer",
        "encrypted_ingest_only": True,
        "oob_mgmt_isolated": True,
        "siem_forward_mtls": True,
        "egress_restricted": True,
        "source_fw_allowlisted": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_log_collector({"collector": "cortex_data_lake"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv226c_ddos_scrubber_audit():
    good = fw_c._evaluate_ddos_scrubber({
        "scrubber": "magic_transit",
        "gre_outer_ip_allowlisted": True,
        "origin_bypass_blocked": True,
        "bgp_auth_and_max_prefix": True,
        "mss_clamping_configured": True,
        "scrubber_api_isolated": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_ddos_scrubber({"scrubber": "akamai_prolexic"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv226d_chassis_mgmt_audit():
    good = fw_d._evaluate_chassis_mgmt({
        "platform": "cisco_ucs",
        "ipmi_udp623_blocked": True,
        "oob_vlan_isolated": True,
        "firmware_repo_pinned": True,
        "kvm_vmedia_tls_only": True,
        "pam_bastion_only": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_chassis_mgmt({"platform": "hpe_oneview"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3410_api_routes_registered(monkeypatch):
    # Patch whichever apiq object "from . import apiq" resolves to. When an earlier
    # test has already imported apiq, that is the real module (a sys.modules stub is
    # ignored); when apiq is not imported yet, importing it here would hit a circular
    # import, so install a stub in sys.modules and on the package instead.
    import app.p4 as p4pkg

    auth = lambda req, scope: {"sub": "tester", "scope": scope}
    orgs = lambda tok: [1]
    real_apiq = getattr(p4pkg, "apiq", None) or sys.modules.get("app.p4.apiq")
    if real_apiq is not None:
        monkeypatch.setattr(real_apiq, "authenticate", auth)
        monkeypatch.setattr(real_apiq, "allowed_orgs", orgs)
    else:
        stub_apiq = types.ModuleType("app.p4.apiq")
        stub_apiq.authenticate = auth
        stub_apiq.allowed_orgs = orgs
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub_apiq)
        monkeypatch.setattr(p4pkg, "apiq", stub_apiq, raising=False)

    class _FakeReq:
        def __init__(self, body):
            self._body = body

        async def json(self):
            return self._body

    r1 = asyncio.run(fw_a.api_audit_cf_doh_https_svcb(_FakeReq({"domain": "example.com", "dnssec_ad": True, "records": ["1 . alpn=h3,h2 ipv4hint=192.0.2.10"]})))
    assert json.loads(r1.body)["posture_grade"] == "A"
    r2 = asyncio.run(fw_b.api_audit_log_collector(_FakeReq({"collector": "cisco_secure_analytics"})))
    assert json.loads(r2.body)["finding_count"] == 5
    r3 = asyncio.run(fw_c.api_audit_ddos_scrubber(_FakeReq({"scrubber": "radware_defensepro"})))
    assert json.loads(r3.body)["finding_count"] == 5
    r4 = asyncio.run(fw_d.api_audit_chassis_mgmt(_FakeReq({"platform": "dell_openmanage"})))
    assert json.loads(r4.body)["finding_count"] == 5
