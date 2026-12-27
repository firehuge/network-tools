"""Tests for Firewall v3270 (FWV212A-FWV212D): Live IANA RDAP DNS + SEL RTAC/Orion/Nessus FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_iana_rdap_dns_tld_bootstrap_fw_auditor as m_dns,
    fw_enterprise_sel_rtac_scadapack_abb_substation_rtu_fw_auditor as m_rtu,
    fw_enterprise_solarwinds_orion_whatsupgold_opmanager_nms_fw_auditor as m_nms,
    fw_enterprise_tenable_nessus_qualys_rapid7_vuln_scanner_fw_auditor as m_scn,
)


def test_iana_rdap_dns_bootstrap_live_endpoint_verified():
    rec = m_dns.fetch_iana_rdap_dns_bootstrap("com")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["service_count"] >= 100
    assert rec["tld_rdap_url"].startswith("https://")
    res = m_dns.evaluate_iana_rdap_dns_posture(rec)
    assert res["schema"] == "mmit.fw.iana_rdap_dns_tld_bootstrap.v1"
    assert res["posture_grade"] == "pass"


def test_iana_rdap_dns_bootstrap_offline_fail_scoring():
    bad = {
        "ok": True,
        "tld": "invalidtld",
        "service_count": 10,
        "publication": "",
        "tld_rdap_url": "",
        "https_only": False,
    }
    res = m_dns.evaluate_iana_rdap_dns_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "incomplete_iana_dns_bootstrap_table" in codes
    assert "tld_missing_authoritative_rdap" in codes


def test_sel_rtac_substation_rtu_auditor_pass_and_fail():
    ok = m_rtu.evaluate_posture({k: True for k, *_ in m_rtu.CHECKS}, deployment_name="rtu-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_rtu.evaluate_posture({}, deployment_name="rtu-open-example")
    assert bad["posture_grade"] == "fail"


def test_solarwinds_orion_nms_auditor_pass_and_fail():
    ok = m_nms.evaluate_posture({k: True for k, *_ in m_nms.CHECKS}, deployment_name="nms-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_nms.evaluate_posture({}, deployment_name="nms-open-example")
    assert bad["posture_grade"] == "fail"


def test_tenable_nessus_scanner_auditor_pass_and_fail():
    ok = m_scn.evaluate_posture({k: True for k, *_ in m_scn.CHECKS}, deployment_name="scn-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_scn.evaluate_posture({}, deployment_name="scn-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_dns, m_rtu, m_nms, m_scn):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_iana_rdap_dns_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
