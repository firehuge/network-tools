"""Tests for Firewall v3180 (FWV203A-FWV203D): Live RIPE Geoloc + OJS/OpenKM/Redmine FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_mantisbt_bugzilla_redmine_phorge_tracker_fw_auditor as m_trk,
    fw_enterprise_ojs_dataverse_inveniordm_research_repo_fw_auditor as m_ojs,
    fw_enterprise_openkm_seeddms_logicaldoc_edms_ocr_fw_auditor as m_edms,
    fw_enterprise_ripe_geoloc_sovereignty_fw_auditor as m_geo,
)


def test_ripe_geoloc_live_endpoint_verified():
    rec = m_geo.fetch_ripe_geoloc("193.0.0.0/21")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert "NL" in rec["countries"]
    res = m_geo.evaluate_geoloc_sovereignty(rec, allowed_countries=["NL", "DE"])
    assert res["schema"] == "mmit.fw.ripe_geoloc_sovereignty.v1"
    assert res["posture_grade"] == "pass"


def test_ripe_geoloc_outside_geofence_fails():
    rec = {
        "ok": True,
        "target_prefix": "198.51.100.0/24",
        "countries": ["XX"],
        "located_resource_count": 1,
        "max_covered_pct": 100.0,
    }
    res = m_geo.evaluate_geoloc_sovereignty(rec, allowed_countries=["US"])
    assert res["posture_grade"] in ("warn", "fail")
    codes = {f["code"] for f in res["findings"]}
    assert "geoloc_country_outside_geofence" in codes


def test_ojs_research_repo_auditor_pass_and_fail():
    ok = m_ojs.evaluate_posture({k: True for k, *_ in m_ojs.CHECKS}, deployment_name="repo-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_ojs.evaluate_posture({}, deployment_name="repo-open-example")
    assert bad["posture_grade"] == "fail"


def test_openkm_edms_auditor_pass_and_fail():
    ok = m_edms.evaluate_posture({k: True for k, *_ in m_edms.CHECKS}, deployment_name="edms-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_edms.evaluate_posture({}, deployment_name="edms-open-example")
    assert bad["posture_grade"] == "fail"


def test_redmine_tracker_auditor_pass_and_fail():
    ok = m_trk.evaluate_posture({k: True for k, *_ in m_trk.CHECKS}, deployment_name="tracker-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_trk.evaluate_posture({}, deployment_name="tracker-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_geo, m_ojs, m_edms, m_trk):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_ripe_geoloc_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
