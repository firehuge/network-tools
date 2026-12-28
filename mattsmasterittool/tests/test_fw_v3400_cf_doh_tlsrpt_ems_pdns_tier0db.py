"""Tests for Firewall wave v3400 (FWV225A-FWV225D)."""
from __future__ import annotations

import asyncio
import json
import sys
import types

from app.p4 import (
    fw_enterprise_bloxone_umbrella_akamai_etp_pdns_fw_auditor as fw_c,
    fw_enterprise_cf_doh_tlsrpt_hygiene_fw_auditor as fw_a,
    fw_enterprise_exadata_sap_hana_db2_tier0_db_fw_auditor as fw_d,
    fw_enterprise_forticlient_ems_anyconnect_hip_vpn_fw_auditor as fw_b,
)


def test_fwv225a_cf_doh_tlsrpt_offline():
    good = fw_a._evaluate_cf_doh_tlsrpt({
        "domain": "example.com",
        "dnssec_ad": True,
        "txt_records": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com;"],
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0
    assert good["rua_target_count"] == 1

    bad = fw_a._evaluate_cf_doh_tlsrpt({
        "domain": "example.com",
        "dnssec_ad": False,
        "txt_records": [],
    })
    assert bad["posture_grade"] in ("C", "D", "F")
    assert bad["finding_count"] == 2


def test_fwv225a_cf_doh_tlsrpt_live_cloudflare():
    res = fw_a._evaluate_cf_doh_tlsrpt({"domain": "cloudflare.com", "live": True})
    assert res["live_checked"] is True
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["tlsrpt_record_count"] == 1
    assert res["rua_target_count"] >= 1
    assert res["posture_grade"] == "A"


def test_fwv225b_ems_hip_vpn_audit():
    good = fw_b._evaluate_ems_hip_vpn({
        "platform": "forticlient_ems",
        "telemetry_proxy_isolated": True,
        "hip_quarantine_enforced": True,
        "split_dns_leak_blocked": True,
        "admin_console_isolated": True,
        "crl_ocsp_pinned": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_ems_hip_vpn({"platform": "cisco_secure_client"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv225c_pdns_forwarder_audit():
    good = fw_c._evaluate_pdns_forwarder({
        "provider": "bloxone",
        "encrypted_upstream_enforced": True,
        "direct_port53_blocked": True,
        "ad_sync_ldaps_only": True,
        "sinkhole_egress_logged": True,
        "va_mgmt_isolated": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_pdns_forwarder({"provider": "cisco_umbrella"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv225d_tier0_db_audit():
    good = fw_d._evaluate_tier0_db({
        "engine": "oracle_exadata",
        "tls_sql_only": True,
        "zero_internet_egress": True,
        "app_tier_only_acl": True,
        "replication_vlan_isolated": True,
        "dba_pam_only": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_tier0_db({"engine": "sap_hana"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3400_api_routes_registered(monkeypatch):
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

    r1 = asyncio.run(fw_a.api_audit_cf_doh_tlsrpt(_FakeReq({"domain": "example.com", "dnssec_ad": True, "txt_records": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com;"]})))
    assert json.loads(r1.body)["posture_grade"] == "A"
    r2 = asyncio.run(fw_b.api_audit_ems_hip_vpn(_FakeReq({"platform": "globalprotect_hip"})))
    assert json.loads(r2.body)["finding_count"] == 5
    r3 = asyncio.run(fw_c.api_audit_pdns_forwarder(_FakeReq({"provider": "akamai_etp"})))
    assert json.loads(r3.body)["finding_count"] == 5
    r4 = asyncio.run(fw_d.api_audit_tier0_db(_FakeReq({"engine": "ibm_db2"})))
    assert json.loads(r4.body)["finding_count"] == 5
