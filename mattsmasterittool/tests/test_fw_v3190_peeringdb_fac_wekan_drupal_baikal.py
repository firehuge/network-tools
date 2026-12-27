"""Tests for Firewall v3190 (FWV204A-FWV204D): Live PeeringDB Fac + Wekan/Drupal/Baikal FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_baikal_radicale_cgit_kallithea_dav_scm_fw_auditor as m_dav,
    fw_enterprise_drupal_joomla_typo3_concretecms_enterprise_cms_fw_auditor as m_cms,
    fw_enterprise_peeringdb_facility_interconnect_fw_auditor as m_pdb,
    fw_enterprise_wekan_planka_kanboard_focalboard_kanban_fw_auditor as m_kan,
)


def test_peeringdb_facility_live_endpoint_verified():
    rec = m_pdb.fetch_peeringdb_facility(1)
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["country_code"] == "US"
    assert rec["net_count"] >= 50
    res = m_pdb.evaluate_facility_interconnect_posture(rec)
    assert res["schema"] == "mmit.fw.peeringdb_facility_interconnect.v1"
    assert res["posture_grade"] == "pass"


def test_peeringdb_facility_offline_fail_scoring():
    bad = {
        "ok": True,
        "facility_id": 99999,
        "facility_name": "Example Single-Homed DC",
        "city": "Example City",
        "country_code": "US",
        "net_count": 1,
        "ix_count": 0,
    }
    res = m_pdb.evaluate_facility_interconnect_posture(bad, min_net_diversity=5)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "facility_low_carrier_diversity" in codes
    assert "facility_no_ixp_fabric" in codes


def test_wekan_kanban_auditor_pass_and_fail():
    ok = m_kan.evaluate_posture({k: True for k, *_ in m_kan.CHECKS}, deployment_name="kanban-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_kan.evaluate_posture({}, deployment_name="kanban-open-example")
    assert bad["posture_grade"] == "fail"


def test_drupal_cms_auditor_pass_and_fail():
    ok = m_cms.evaluate_posture({k: True for k, *_ in m_cms.CHECKS}, deployment_name="cms-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_cms.evaluate_posture({}, deployment_name="cms-open-example")
    assert bad["posture_grade"] == "fail"


def test_baikal_dav_scm_auditor_pass_and_fail():
    ok = m_dav.evaluate_posture({k: True for k, *_ in m_dav.CHECKS}, deployment_name="dav-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_dav.evaluate_posture({}, deployment_name="dav-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_pdb, m_kan, m_cms, m_dav):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_peeringdb_fac_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
