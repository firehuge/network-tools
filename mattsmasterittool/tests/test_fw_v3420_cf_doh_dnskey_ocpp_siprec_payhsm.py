"""Unit & live zero-key API tests for Firewall wave v3420 (FWV227A-FWV227D)."""
from __future__ import annotations

import asyncio
import json

from app.p4 import fw_enterprise_cf_doh_dnskey_rfc4034_crypto_fw_auditor as fw_a
from app.p4 import fw_enterprise_ocpp201_ev_charging_csms_mtls_fw_auditor as fw_b
from app.p4 import fw_enterprise_nice_verint_calabrio_siprec_rfc7866_fw_auditor as fw_c
from app.p4 import fw_enterprise_payshield_futurex_atalla_payment_hsm_fw_auditor as fw_d


def test_fwv227a_live_cf_doh_dnskey_cloudflare():
    live = fw_a.fetch_cf_doh_dnskey("cloudflare.com")
    assert live["domain"] == "cloudflare.com"
    assert live["dnssec_ad"] is True
    assert len(live["keys"]) >= 2

    res = fw_a._evaluate_dnskey({"domain": "cloudflare.com", "live_fetch": True})
    assert res["posture_grade"] == "A"
    assert res["ksk_present"] is True
    assert res["zsk_present"] is True
    assert res["deprecated_alg_present"] is False
    assert res["finding_count"] == 0


def test_fwv227a_offline_dnskey_bad_and_good():
    good = fw_a._evaluate_dnskey({
        "domain": "example.org",
        "dnssec_ad": True,
        "keys": [
            {"flags": 257, "protocol": 3, "algorithm": 13},
            {"flags": 256, "protocol": 3, "algorithm": 13},
        ],
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_a._evaluate_dnskey({
        "domain": "example.net",
        "dnssec_ad": False,
        "keys": [{"flags": 256, "protocol": 3, "algorithm": 5}],
    })
    assert bad["posture_grade"] == "F"
    assert bad["deprecated_alg_present"] is True
    assert bad["finding_count"] >= 4


def test_fwv227b_ocpp201_ev_charging_csms():
    good = fw_b._evaluate_ocpp_csms({
        "vendor": "abb_terra",
        "ocpp_profile3_mtls": True,
        "wss_tls13_only": True,
        "charger_vlan_isolated": True,
        "ota_firmware_allowlisted": True,
        "east_west_blocked": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_ocpp_csms({"vendor": "kempower"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv227c_siprec_rfc7866_recording():
    good = fw_c._evaluate_siprec_recording({
        "platform": "verint",
        "siprec_tls_srtp_enforced": True,
        "sbc_to_srs_acl_pinned": True,
        "pci_dtmf_masking_active": True,
        "cleartext_rtp_mirror_blocked": True,
        "archive_egress_locked": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_siprec_recording({"platform": "calabrio"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv227d_payment_hsm_enclave():
    good = fw_d._evaluate_payment_hsm({
        "hsm_vendor": "thales_payshield_10k",
        "host_cmd_tls13_mtls": True,
        "pci_cde_vlan_isolated": True,
        "mgmt_console_oob_only": True,
        "acquirer_switch_allowlisted": True,
        "internet_egress_denied": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_payment_hsm({"hsm_vendor": "futurex_excrypt"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3420_api_routes_registered(monkeypatch):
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

    r1 = asyncio.run(fw_a.api_audit_cf_doh_dnskey(_FakeReq({
        "domain": "example.com",
        "dnssec_ad": True,
        "keys": [
            {"flags": 257, "protocol": 3, "algorithm": 13},
            {"flags": 256, "protocol": 3, "algorithm": 13},
        ],
    })))
    assert json.loads(r1.body)["posture_grade"] == "A"

    r2 = asyncio.run(fw_b.api_audit_ocpp_csms(_FakeReq({"vendor": "chargepoint"})))
    assert json.loads(r2.body)["finding_count"] == 5

    r3 = asyncio.run(fw_c.api_audit_siprec_recording(_FakeReq({"platform": "nice_cxone"})))
    assert json.loads(r3.body)["finding_count"] == 5

    r4 = asyncio.run(fw_d.api_audit_payment_hsm(_FakeReq({"hsm_vendor": "atalla"})))
    assert json.loads(r4.body)["finding_count"] == 5
