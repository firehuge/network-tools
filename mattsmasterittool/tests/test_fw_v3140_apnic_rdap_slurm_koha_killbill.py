"""Tests for Firewall v3140 (FWV199A-FWV199D): Live APNIC RDAP + Slurm/Koha/KillBill FW auditors."""
from __future__ import annotations

import asyncio
import json

from app.p4 import (
    fw_enterprise_apnic_rdap_ip_delegation_fw_auditor as m_apnic,
    fw_enterprise_killbill_akaunting_osticket_freescout_fw_auditor as m_kb,
    fw_enterprise_koha_folio_vufind_evergreen_ils_fw_auditor as m_ils,
    fw_enterprise_slurm_openondemand_jupyterhub_hpc_fw_auditor as m_hpc,
)


def test_apnic_rdap_live_endpoint_verified():
    rec = m_apnic.fetch_apnic_rdap_ip("1.1.1.0/24")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["country_code"] == "AU"
    assert "active" in [s.lower() for s in rec["status_list"]]
    res = m_apnic.evaluate_apnic_rdap_posture(rec)
    assert res["schema"] == "mmit.fw.apnic_rdap_delegation.v1"
    assert res["posture_grade"] == "pass"


def test_apnic_rdap_offline_fail_scoring():
    bad = {
        "ok": True,
        "target_prefix": "198.51.100.0/24",
        "rdap_handle": "198.51.100.0 - 198.51.100.255",
        "net_name": "",
        "country_code": "AU",
        "status_list": ["inactive"],
        "entity_count": 0,
        "abuse_contact_present": False,
    }
    res = m_apnic.evaluate_apnic_rdap_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "rdap_prefix_not_active" in codes
    assert "rdap_missing_abuse_contact" in codes


def test_slurm_hpc_auditor_pass_and_fail():
    all_pass = {k: True for k, *_ in m_hpc.CHECKS}
    ok = m_hpc.evaluate_posture(all_pass, deployment_name="hpc-prod-example")
    assert ok["posture_grade"] == "pass"
    assert ok["risk_score"] == 0
    bad = m_hpc.evaluate_posture({}, deployment_name="hpc-lab-example")
    assert bad["posture_grade"] == "fail"
    assert bad["risk_score"] == 100


def test_koha_folio_ils_auditor_pass_and_fail():
    all_pass = {k: True for k, *_ in m_ils.CHECKS}
    ok = m_ils.evaluate_posture(all_pass, deployment_name="ils-prod-example")
    assert ok["posture_grade"] == "pass"
    assert ok["passed_controls"] == len(m_ils.CHECKS)
    bad = m_ils.evaluate_posture({}, deployment_name="ils-open-example")
    assert bad["posture_grade"] == "fail"


def test_killbill_akaunting_inbox_auditor_pass_and_fail():
    all_pass = {k: True for k, *_ in m_kb.CHECKS}
    ok = m_kb.evaluate_posture(all_pass, deployment_name="billing-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_kb.evaluate_posture({}, deployment_name="billing-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_apnic, m_hpc, m_ils, m_kb):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_apnic_rdap_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
