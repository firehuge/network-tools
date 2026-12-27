"""Tests for Firewall v3150 (FWV200A-FWV200D): Live RIPE RDAP + Nominatim/OpenEMR/OpenGrok FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_nominatim_pelias_osrm_valhalla_routing_fw_auditor as m_geo,
    fw_enterprise_openemr_openmrs_bahmni_gnuhealth_ehr_fw_auditor as m_ehr,
    fw_enterprise_opengrok_zoekt_pterodactyl_pelican_panel_fw_auditor as m_code,
    fw_enterprise_ripe_rdap_ip_allocation_fw_auditor as m_ripe,
)


def test_ripe_rdap_live_endpoint_verified():
    rec = m_ripe.fetch_ripe_rdap_ip("193.0.0.0/21")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["country_code"] == "NL"
    assert "active" in [s.lower() for s in rec["status_list"]]
    res = m_ripe.evaluate_ripe_rdap_posture(rec)
    assert res["schema"] == "mmit.fw.ripe_rdap_allocation.v1"
    assert res["posture_grade"] == "pass"


def test_ripe_rdap_offline_fail_scoring():
    bad = {
        "ok": True,
        "target_prefix": "198.51.100.0/24",
        "rdap_handle": "198.51.100.0 - 198.51.100.255",
        "net_name": "EXAMPLE-NET",
        "country_code": "NL",
        "allocation_type": "",
        "status_list": ["inactive"],
        "entity_count": 0,
        "abuse_contact_present": False,
    }
    res = m_ripe.evaluate_ripe_rdap_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "ripe_rdap_prefix_not_active" in codes
    assert "ripe_rdap_missing_abuse_contact" in codes


def test_nominatim_routing_auditor_pass_and_fail():
    ok = m_geo.evaluate_posture({k: True for k, *_ in m_geo.CHECKS}, deployment_name="geo-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_geo.evaluate_posture({}, deployment_name="geo-open-example")
    assert bad["posture_grade"] == "fail"


def test_openemr_ehr_auditor_pass_and_fail():
    ok = m_ehr.evaluate_posture({k: True for k, *_ in m_ehr.CHECKS}, deployment_name="ehr-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_ehr.evaluate_posture({}, deployment_name="ehr-open-example")
    assert bad["posture_grade"] == "fail"


def test_opengrok_wings_auditor_pass_and_fail():
    ok = m_code.evaluate_posture({k: True for k, *_ in m_code.CHECKS}, deployment_name="wings-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_code.evaluate_posture({}, deployment_name="wings-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_ripe, m_geo, m_ehr, m_code):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_ripe_rdap_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
