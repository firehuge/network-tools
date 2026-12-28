"""Tests for Firewall wave v3370 (FWV222A-FWV222D)."""
from __future__ import annotations

import asyncio
import json

from app.p4 import (
    fw_enterprise_cradlepoint_peplink_digi_cellular_oob_fw_auditor as fw_c,
    fw_enterprise_duo_securid_pingid_mfa_proxy_fw_auditor as fw_b,
    fw_enterprise_varonis_forcepoint_symantec_dspm_dlp_fw_auditor as fw_d,
    fw_enterprise_verisign_rdap_net_lock_fw_auditor as fw_a,
)


def test_fwv222a_verisign_rdap_net_offline_hardened_and_weak():
    good = fw_a._evaluate_verisign_rdap_net({
        "domain": "example.net",
        "delegation_signed": True,
        "statuses": [
            "server delete prohibited",
            "server transfer prohibited",
            "server update prohibited",
        ],
        "nameservers": ["ns1.example.net", "ns2.example.net"],
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0
    assert good["server_lock_count"] == 3

    bad = fw_a._evaluate_verisign_rdap_net({
        "domain": "example.net",
        "delegation_signed": False,
        "statuses": [],
        "nameservers": ["ns1.example.net"],
    })
    assert bad["posture_grade"] in ("D", "F")
    assert bad["finding_count"] == 4


def test_fwv222a_verisign_rdap_net_live_cloudflare():
    res = fw_a._evaluate_verisign_rdap_net({"domain": "cloudflare.net", "live": True})
    assert res["live_checked"] is True
    assert res["http_status"] == 200
    assert res["delegation_signed"] is True
    assert res["server_lock_count"] == 3
    assert res["nameserver_count"] >= 2
    assert res["posture_grade"] == "A"


def test_fwv222b_mfa_proxy_audit():
    good = fw_b._evaluate_mfa_proxy({
        "platform": "duo_auth_proxy",
        "radsec_tls_enforced": True,
        "ldaps_only_to_ad": True,
        "fail_closed_mode": True,
        "egress_api_pinned": True,
        "secret_rotation_days": 90,
        "admin_vlan_isolated": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_mfa_proxy({"platform": "rsa_securid"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv222c_cellular_oob_audit():
    good = fw_c._evaluate_cellular_oob({
        "vendor": "cradlepoint",
        "wan_mgmt_blocked": True,
        "private_apn_or_ikev2": True,
        "split_tunnel_blocked": True,
        "controller_egress_pinned": True,
        "oob_console_isolated": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_cellular_oob({"vendor": "peplink"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv222d_dspm_dlp_audit():
    good = fw_d._evaluate_dspm_dlp({
        "suite": "varonis",
        "icap_tls_enforced": True,
        "smbv3_signing_enforced": True,
        "enforce_console_isolated": True,
        "agent_mtls_pinned": True,
        "quarantine_egress_blocked": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_dspm_dlp({"suite": "forcepoint"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3370_api_routes_registered(monkeypatch):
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

    r1 = asyncio.run(fw_a.api_audit_verisign_rdap_net(_FakeReq({"domain": "example.net", "delegation_signed": True, "statuses": ["server delete prohibited", "server transfer prohibited", "server update prohibited"], "nameservers": ["ns1.example.net", "ns2.example.net"]})))
    assert json.loads(r1.body)["posture_grade"] == "A"
    r2 = asyncio.run(fw_b.api_audit_mfa_proxy(_FakeReq({"platform": "pingid"})))
    assert json.loads(r2.body)["finding_count"] == 5
    r3 = asyncio.run(fw_c.api_audit_cellular_oob(_FakeReq({"vendor": "digi"})))
    assert json.loads(r3.body)["finding_count"] == 5
    r4 = asyncio.run(fw_d.api_audit_dspm_dlp(_FakeReq({"suite": "symantec"})))
    assert json.loads(r4.body)["finding_count"] == 5
