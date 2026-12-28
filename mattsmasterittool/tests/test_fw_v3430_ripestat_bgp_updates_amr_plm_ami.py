"""Unit & live zero-key API tests for Firewall wave v3430 (FWV228A-FWV228D)."""
from __future__ import annotations

import asyncio
import json

from app.p4 import fw_enterprise_ripestat_bgp_updates_flap_stability_fw_auditor as fw_a
from app.p4 import fw_enterprise_locus_mir_autostore_amr_robotics_fw_auditor as fw_b
from app.p4 import fw_enterprise_teamcenter_enovia_windchill_plm_vault_fw_auditor as fw_c
from app.p4 import fw_enterprise_itron_landisgyr_sensus_ami_derms_fw_auditor as fw_d


def test_fwv228a_live_ripestat_bgp_updates():
    live = fw_a.fetch_ripestat_bgp_updates("1.1.1.0/24", hours=2)
    assert live["prefix"] == "1.1.1.0/24"
    assert live["status"] == "ok"
    assert live["nr_updates"] >= 0

    res = fw_a._evaluate_bgp_updates({"prefix": "1.1.1.0/24", "live_fetch": True, "hours": 2})
    assert res["prefix"] == "1.1.1.0/24"
    assert res["posture_grade"] in ("A", "B", "C")


def test_fwv228a_offline_bgp_updates_good_and_bad():
    good = fw_a._evaluate_bgp_updates({
        "prefix": "192.0.2.0/24",
        "nr_updates": 4,
        "withdrawals": 0,
        "api_ok": True,
        "rpki_roa_valid": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_a._evaluate_bgp_updates({
        "prefix": "198.51.100.0/24",
        "nr_updates": 500,
        "withdrawals": 320,
        "api_ok": False,
        "multi_origin_conflict": True,
        "rpki_roa_valid": False,
    })
    assert bad["posture_grade"] == "F"
    assert bad["flap_storm_detected"] is True
    assert bad["finding_count"] == 5


def test_fwv228b_amr_robotics():
    good = fw_b._evaluate_amr_robotics({
        "platform": "mir_fleet",
        "ot_robotics_vlan_isolated": True,
        "fleet_ctrl_mtls_enforced": True,
        "wcs_erp_dmz_allowlisted": True,
        "ota_firmware_signed_locked": True,
        "robot_lateral_blocked": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_amr_robotics({"platform": "autostore_wcs"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv228c_plm_vault():
    good = fw_c._evaluate_plm_vault({
        "plm_vendor": "ptc_windchill",
        "cad_cache_tls13_enforced": True,
        "enclave_vlan_segmented": True,
        "vdi_only_ingress_acl": True,
        "bulk_export_dlp_inspected": True,
        "vault_internet_egress_denied": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_plm_vault({"plm_vendor": "dassault_enovia"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv228d_ami_derms():
    good = fw_d._evaluate_ami_derms({
        "ami_platform": "landisgyr_gridstream",
        "collector_tls13_mtls": True,
        "esp_dmz_enforced": True,
        "mdm_billing_proxy_acl": True,
        "meter_ota_signed_locked": True,
        "corp_to_collector_denied": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_d._evaluate_ami_derms({"ami_platform": "sensus_flexnet"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fw_v3430_api_routes_registered(monkeypatch):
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

    r1 = asyncio.run(fw_a.api_audit_ripestat_bgp_updates(_FakeReq({"prefix": "203.0.113.0/24", "nr_updates": 2, "withdrawals": 0})))
    assert json.loads(r1.body)["posture_grade"] == "A"

    r2 = asyncio.run(fw_b.api_audit_amr_robotics(_FakeReq({"platform": "locus_robotics"})))
    assert json.loads(r2.body)["finding_count"] == 5

    r3 = asyncio.run(fw_c.api_audit_plm_vault(_FakeReq({"plm_vendor": "siemens_teamcenter"})))
    assert json.loads(r3.body)["finding_count"] == 5

    r4 = asyncio.run(fw_d.api_audit_ami_derms(_FakeReq({"ami_platform": "itron_openway"})))
    assert json.loads(r4.body)["finding_count"] == 5
