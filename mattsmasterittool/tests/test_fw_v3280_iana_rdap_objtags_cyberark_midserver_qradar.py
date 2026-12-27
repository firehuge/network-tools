"""Tests for Firewall v3280 (FWV213A-FWV213D): Live IANA RDAP ObjTags + CyberArk/MID/QRadar FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_cyberark_delinea_beyondtrust_pam_vault_fw_auditor as m_pam,
    fw_enterprise_iana_rdap_object_tags_bootstrap_fw_auditor as m_obj,
    fw_enterprise_servicenow_mid_bmc_helix_ivanti_itsm_fw_auditor as m_mid,
    fw_enterprise_splunk_qradar_arcsight_logrhythm_siem_fw_auditor as m_siem,
)


def test_iana_rdap_object_tags_live_endpoint_verified():
    rec = m_obj.fetch_iana_rdap_object_tags("ARIN")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["service_count"] >= 5
    assert rec["registry_rdap_url"].startswith("https://")
    res = m_obj.evaluate_iana_rdap_object_tags_posture(rec)
    assert res["schema"] == "mmit.fw.iana_rdap_object_tags_bootstrap.v1"
    assert res["posture_grade"] == "pass"


def test_iana_rdap_object_tags_offline_fail_scoring():
    bad = {
        "ok": True,
        "object_tag": "UNKNOWNTAG",
        "service_count": 2,
        "publication": "",
        "registry_rdap_url": "",
        "https_only": False,
    }
    res = m_obj.evaluate_iana_rdap_object_tags_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "incomplete_iana_object_tags_table" in codes
    assert "object_tag_missing_authoritative_rdap" in codes


def test_cyberark_pam_vault_auditor_pass_and_fail():
    ok = m_pam.evaluate_posture({k: True for k, *_ in m_pam.CHECKS}, deployment_name="pam-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_pam.evaluate_posture({}, deployment_name="pam-open-example")
    assert bad["posture_grade"] == "fail"


def test_servicenow_mid_itsm_auditor_pass_and_fail():
    ok = m_mid.evaluate_posture({k: True for k, *_ in m_mid.CHECKS}, deployment_name="mid-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_mid.evaluate_posture({}, deployment_name="mid-open-example")
    assert bad["posture_grade"] == "fail"


def test_splunk_qradar_siem_auditor_pass_and_fail():
    ok = m_siem.evaluate_posture({k: True for k, *_ in m_siem.CHECKS}, deployment_name="siem-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_siem.evaluate_posture({}, deployment_name="siem-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_obj, m_pam, m_mid, m_siem):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_iana_rdap_objtags_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
