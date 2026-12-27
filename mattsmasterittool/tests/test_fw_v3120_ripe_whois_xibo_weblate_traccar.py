"""Tests for Firewall v3120 (FWV197A-FWV197D) — Live RIPE Stat WHOIS/IRR + Xibo/Weblate/Traccar FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_ripe_whois_irr_autnum_fw_auditor as m_whir,
    fw_enterprise_traccar_fleetbase_openboxes_wms_fw_auditor as m_flet,
    fw_enterprise_weblate_tolgee_pontoon_i18n_tms_fw_auditor as m_i18n,
    fw_enterprise_xibo_anthias_screenly_signage_fw_auditor as m_sign,
)


def test_fwv197a_ripe_whois_irr_offline_pass_and_drift() -> None:
    res_ok = m_whir.audit_policy({
        "asn": "AS64512",
        "expected_as_name": "EXAMPLE-AS",
        "expected_authority": "arin",
        "require_irr": True,
        "live": False,
        "snapshot": {
            "authorities": ["arin"],
            "records": [[{"key": "ASName", "value": "EXAMPLE-AS"}]],
            "irr_records": [[{"key": "aut-num", "value": "AS64512"}]],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["as_name"] == "EXAMPLE-AS"

    res_bad = m_whir.audit_policy({
        "asn": "AS64513",
        "expected_as_name": "EXPECTED-AS",
        "expected_authority": "ripe",
        "require_irr": True,
        "live": False,
        "snapshot": {"authorities": ["arin"], "records": [], "irr_records": []},
    })
    assert res_bad["status"] == "fail"
    assert {"WHIR-02", "WHIR-03", "WHIR-04", "WHIR-05"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv197a_ripe_whois_irr_live_as13335() -> None:
    res = m_whir.audit_policy({
        "asn": "AS13335",
        "expected_as_name": "CLOUDFLARENET",
        "expected_authority": "arin",
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["as_name"] == "CLOUDFLARENET"
    assert "arin" in res["authorities"]
    assert res["whois_record_count"] >= 1
    assert res["status"] == "pass"
    assert "FWV197A" in m_whir.render_markdown(res)


def test_fwv197b_xibo_signage_fw_auditor() -> None:
    bad = (
        "rule x1 from untrust to signage-cms service xibo-cms action allow log-end no\n"
        "rule x2 from signage-vlan to mgmt-vlan action allow\n"
        "rule x3 from user-vlan to signage-db service xmr-9505 action allow\n"
        "rule x4 from signage-vlan to untrust destination any action allow\n"
        "rule x5 from signage-vlan to signage-cms service xibo-http action allow\n"
    )
    res_bad = m_sign.audit_policy({"device": "fw-sign-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_sign.audit_policy({"device": "fw-sign-01", "config_text": "rule ok from signage-vlan to signage-cms service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv197c_weblate_i18n_fw_auditor() -> None:
    bad = (
        "rule w1 from untrust to i18n-dmz service weblate action allow log-end no\n"
        "rule w2 from i18n-dmz to mgmt-vlan action allow\n"
        "rule w3 from user-vlan to i18n-db service postgres-5432 action allow\n"
        "rule w4 from i18n-dmz to untrust destination any action allow\n"
        "rule w5 from user-vlan to i18n-dmz service weblate-http action allow\n"
    )
    res_bad = m_i18n.audit_policy({"device": "fw-i18n-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_i18n.audit_policy({"device": "fw-i18n-01", "config_text": "rule ok from sso-vpn to i18n-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv197d_traccar_fleet_wms_fw_auditor() -> None:
    bad = (
        "rule t1 from untrust to fleet-dmz service traccar-admin action allow log-end no\n"
        "rule t2 from fleet-dmz to mgmt-vlan action allow\n"
        "rule t3 from user-vlan to fleet-db service mysql-3306 action allow\n"
        "rule t4 from fleet-dmz to untrust destination any action allow\n"
        "rule t5 from user-vlan to fleet-dmz service traccar-http action allow\n"
    )
    res_bad = m_flet.audit_policy({"device": "fw-fleet-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_flet.audit_policy({"device": "fw-fleet-01", "config_text": "rule ok from sso-vpn to fleet-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3120_ui_and_markdown_routes() -> None:
    for mod in (m_whir, m_sign, m_i18n, m_flet):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
