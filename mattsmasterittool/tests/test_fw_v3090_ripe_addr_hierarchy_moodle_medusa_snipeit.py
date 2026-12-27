"""Tests for Firewall v3090 (FWV194A-FWV194D) — Live RIPE Stat Address-Space-Hierarchy + Moodle/MedusaJS/Snipe-IT FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_medusa_saleor_prestashop_magento_ecom_fw_auditor as m_ecom,
    fw_enterprise_moodle_canvas_openedx_chamilo_lms_fw_auditor as m_lmsf,
    fw_enterprise_ripe_addr_hierarchy_rir_fw_auditor as m_ashr,
    fw_enterprise_snipeit_inventree_openmaint_cmms_fw_auditor as m_cmms,
)


def test_fwv194a_ripe_addr_hierarchy_offline_pass_and_drift() -> None:
    res_ok = m_ashr.audit_policy({
        "prefix": "192.0.2.0/24",
        "expected_rir": "ripe",
        "expected_netname": "EXAMPLE-NET",
        "max_more_specific": 0,
        "live": False,
        "snapshot": {
            "rir": "ripe",
            "exact": [{"inetnum": "192.0.2.0 - 192.0.2.255", "netname": "EXAMPLE-NET", "status": "ASSIGNED PA"}],
            "less_specific": [{"inetnum": "192.0.2.0 - 192.0.2.255", "netname": "EXAMPLE-ALLOC", "status": "ALLOCATED PA"}],
            "more_specific": [],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["primary_netname"] == "EXAMPLE-NET"
    assert res_ok["exact_matches"] == 1

    res_bad = m_ashr.audit_policy({
        "prefix": "198.51.100.0/24",
        "expected_rir": "ripe",
        "expected_netname": "EXPECTED-NET",
        "max_more_specific": 0,
        "live": False,
        "snapshot": {
            "rir": "arin",
            "exact": [],
            "less_specific": [],
            "more_specific": [{"inetnum": "198.51.100.0 - 198.51.100.127"}],
        },
    })
    assert res_bad["status"] == "fail"
    assert {"ASHR-02", "ASHR-03", "ASHR-04", "ASHR-05"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv194a_ripe_addr_hierarchy_live_ripe_ncc() -> None:
    res = m_ashr.audit_policy({
        "prefix": "193.0.0.0/21",
        "expected_rir": "ripe",
        "expected_netname": "RIPE-NCC",
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["rir"] == "ripe"
    assert res["exact_matches"] >= 1
    assert res["primary_netname"] == "RIPE-NCC"
    assert res["status"] == "pass"
    assert "FWV194A" in m_ashr.render_markdown(res)


def test_fwv194b_moodle_lms_fw_auditor() -> None:
    bad = (
        "rule l1 from untrust to lms-dmz service moodle action allow log-end no\n"
        "rule l2 from lms-dmz to mgmt-vlan action allow\n"
        "rule l3 from user-vlan to lms-db service postgres-5432 action allow\n"
        "rule l4 from lms-dmz to untrust destination any action allow\n"
        "rule l5 from user-vlan to lms-dmz service moodle-http action allow\n"
    )
    res_bad = m_lmsf.audit_policy({"device": "fw-lms-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_lmsf.audit_policy({"device": "fw-lms-01", "config_text": "rule ok from waf-proxy to lms-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv194c_medusa_ecom_pci_fw_auditor() -> None:
    bad = (
        "rule e1 from untrust to ecom-cde service magento-admin action allow log-end no\n"
        "rule e2 from ecom-cde to mgmt-vlan action allow\n"
        "rule e3 from user-vlan to ecom-db service mysql-3306 action allow\n"
        "rule e4 from ecom-cde to untrust destination any action allow\n"
        "rule e5 from user-vlan to ecom-cde service checkout-http action allow\n"
    )
    res_bad = m_ecom.audit_policy({"device": "fw-ecom-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_ecom.audit_policy({"device": "fw-ecom-01", "config_text": "rule ok from waf-proxy to ecom-cde service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv194d_snipeit_cmms_fw_auditor() -> None:
    bad = (
        "rule m1 from untrust to cmms-tier service snipeit action allow log-end no\n"
        "rule m2 from cmms-tier to mgmt-vlan action allow\n"
        "rule m3 from user-vlan to cmms-db service postgres-5432 action allow\n"
        "rule m4 from cmms-tier to untrust destination any action allow\n"
        "rule m5 from user-vlan to cmms-tier service snipeit-http action allow\n"
    )
    res_bad = m_cmms.audit_policy({"device": "fw-cmms-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_cmms.audit_policy({"device": "fw-cmms-01", "config_text": "rule ok from sso-proxy to cmms-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3090_ui_and_markdown_routes() -> None:
    for mod in (m_ashr, m_lmsf, m_ecom, m_cmms):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
