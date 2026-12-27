"""Tests for Firewall v3100 (FWV195A-FWV195D) — Live RIPE Stat IANA Registry + GeoServer/Aleph/Senaite LIMS FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_aleph_docassemble_ediscovery_legal_fw_auditor as m_edis,
    fw_enterprise_geoserver_qgis_martin_tileserver_gis_fw_auditor as m_gisf,
    fw_enterprise_ripe_iana_registry_bogon_fw_auditor as m_iana,
    fw_enterprise_senaite_elabftw_redcap_openspecimen_lims_fw_auditor as m_lims,
)


def test_fwv195a_ripe_iana_registry_offline_pass_and_bogon() -> None:
    res_ok = m_iana.audit_policy({
        "prefix": "192.0.2.0/24",
        "expected_designation": "APNIC",
        "live": False,
        "snapshot": {
            "resources": [{
                "resource": "192.0.2.0/24",
                "details": {"Designation": "APNIC", "RDAP": "https://rdap.apnic.net/", "Status [1]": "ALLOCATED"},
            }]
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["designation"] == "APNIC"

    res_bad = m_iana.audit_policy({
        "prefix": "198.51.100.0/24",
        "expected_designation": "ARIN",
        "live": False,
        "snapshot": {
            "resources": [{
                "resource": "198.51.100.0/24",
                "details": {"Designation": "IANA-SPECIAL", "Status [1]": "RESERVED"},
            }]
        },
    })
    assert res_bad["status"] == "fail"
    assert {"IANA-03", "IANA-05", "IANA-06"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv195a_ripe_iana_registry_live_1_1_1_0() -> None:
    res = m_iana.audit_policy({
        "prefix": "1.1.1.0/24",
        "expected_designation": "APNIC",
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["iana_block"] == "1.0.0.0/8"
    assert res["designation"] == "APNIC"
    assert res["allocation_status"] == "ALLOCATED"
    assert res["status"] == "pass"
    assert "FWV195A" in m_iana.render_markdown(res)


def test_fwv195b_geoserver_gis_fw_auditor() -> None:
    bad = (
        "rule g1 from untrust to gis-dmz service geoserver action allow log-end no\n"
        "rule g2 from gis-dmz to mgmt-vlan action allow\n"
        "rule g3 from user-vlan to gis-db service postgis-5432 action allow\n"
        "rule g4 from gis-dmz to untrust destination any action allow\n"
        "rule g5 from user-vlan to gis-dmz service geoserver-http action allow\n"
    )
    res_bad = m_gisf.audit_policy({"device": "fw-gis-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_gisf.audit_policy({"device": "fw-gis-01", "config_text": "rule ok from waf-proxy to gis-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv195c_aleph_ediscovery_legal_fw_auditor() -> None:
    bad = (
        "rule d1 from untrust to legal-dmz service aleph-edisc action allow log-end no\n"
        "rule d2 from legal-dmz to mgmt-vlan action allow\n"
        "rule d3 from user-vlan to legal-db service elastic-9200 action allow\n"
        "rule d4 from legal-dmz to untrust destination any action allow\n"
        "rule d5 from user-vlan to legal-dmz service aleph-http action allow\n"
    )
    res_bad = m_edis.audit_policy({"device": "fw-legal-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_edis.audit_policy({"device": "fw-legal-01", "config_text": "rule ok from sso-vpn to legal-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv195d_senaite_lims_fw_auditor() -> None:
    bad = (
        "rule s1 from untrust to lims-tier service redcap action allow log-end no\n"
        "rule s2 from lims-tier to mgmt-vlan action allow\n"
        "rule s3 from user-vlan to lims-db service mysql-3306 action allow\n"
        "rule s4 from lims-tier to untrust destination any action allow\n"
        "rule s5 from user-vlan to lims-tier service redcap-http action allow\n"
    )
    res_bad = m_lims.audit_policy({"device": "fw-lims-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_lims.audit_policy({"device": "fw-lims-01", "config_text": "rule ok from sso-vpn to lims-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3100_ui_and_markdown_routes() -> None:
    for mod in (m_iana, m_gisf, m_edis, m_lims):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
