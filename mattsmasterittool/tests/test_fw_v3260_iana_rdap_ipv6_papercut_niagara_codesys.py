"""Tests for Firewall v3260 (FWV211A-FWV211D): Live IANA RDAP IPv6 + PaperCut/Niagara/CODESYS FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_iana_rdap_ipv6_bootstrap_rir_fw_auditor as m_v6,
    fw_enterprise_niagara_tridium_bacnet_sc_metasys_bms_fw_auditor as m_bms,
    fw_enterprise_openplc_codesys_beckhoff_twincat_plc_ot_fw_auditor as m_plc,
    fw_enterprise_papercut_printix_cups_ipp_print_server_fw_auditor as m_prt,
)


def test_iana_rdap_ipv6_bootstrap_live_endpoint_verified():
    rec = m_v6.fetch_iana_rdap_ipv6_bootstrap("2606:4700:4700::1111")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["service_count"] >= 5
    assert rec["rir_rdap_url"].startswith("https://")
    res = m_v6.evaluate_iana_rdap_ipv6_posture(rec)
    assert res["schema"] == "mmit.fw.iana_rdap_ipv6_bootstrap.v1"
    assert res["posture_grade"] == "pass"


def test_iana_rdap_ipv6_bootstrap_offline_fail_scoring():
    bad = {
        "ok": True,
        "ipv6_address": "2001:db8::/32",
        "matched_prefix": "",
        "service_count": 2,
        "publication": "",
        "rir_rdap_url": "",
        "https_only": False,
    }
    res = m_v6.evaluate_iana_rdap_ipv6_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "incomplete_rir_ipv6_bootstrap_table" in codes
    assert "ipv6_prefix_unassigned_in_iana_rdap" in codes


def test_papercut_print_server_auditor_pass_and_fail():
    ok = m_prt.evaluate_posture({k: True for k, *_ in m_prt.CHECKS}, deployment_name="prt-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_prt.evaluate_posture({}, deployment_name="prt-open-example")
    assert bad["posture_grade"] == "fail"


def test_niagara_bms_auditor_pass_and_fail():
    ok = m_bms.evaluate_posture({k: True for k, *_ in m_bms.CHECKS}, deployment_name="bms-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_bms.evaluate_posture({}, deployment_name="bms-open-example")
    assert bad["posture_grade"] == "fail"


def test_openplc_codesys_auditor_pass_and_fail():
    ok = m_plc.evaluate_posture({k: True for k, *_ in m_plc.CHECKS}, deployment_name="plc-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_plc.evaluate_posture({}, deployment_name="plc-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_v6, m_prt, m_bms, m_plc):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_iana_rdap_ipv6_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
