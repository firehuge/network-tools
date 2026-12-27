"""Tests for Firewall v3200 (FWV205A-FWV205D): Live Google DoH CAA/DNSSEC + OpenCart/Wiki.js/Ntfy FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_google_doh_caa_dnssec_fw_auditor as m_doh,
    fw_enterprise_ntfy_gotify_apprise_pushbits_alert_broker_fw_auditor as m_ntfy,
    fw_enterprise_opencart_sylius_shopware_bagisto_commerce_fw_auditor as m_shop,
    fw_enterprise_wikijs_dokuwiki_mediawiki_xwiki_kb_fw_auditor as m_wiki,
)


def test_google_doh_caa_live_endpoint_verified():
    rec = m_doh.fetch_google_doh_caa("cloudflare.com")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["dns_status"] == 0
    assert rec["dnssec_ad"] is True
    assert rec["caa_record_count"] >= 1
    res = m_doh.evaluate_doh_caa_dnssec_posture(rec)
    assert res["schema"] == "mmit.fw.google_doh_caa_dnssec.v1"
    assert res["posture_grade"] == "pass"


def test_google_doh_caa_offline_fail_scoring():
    bad = {
        "ok": True,
        "domain_name": "example.org",
        "dns_status": 0,
        "dnssec_ad": False,
        "caa_record_count": 0,
        "has_iodef": False,
    }
    res = m_doh.evaluate_doh_caa_dnssec_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "missing_caa_issuance_policy" in codes
    assert "dnssec_ad_flag_not_validated" in codes


def test_opencart_commerce_auditor_pass_and_fail():
    ok = m_shop.evaluate_posture({k: True for k, *_ in m_shop.CHECKS}, deployment_name="shop-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_shop.evaluate_posture({}, deployment_name="shop-open-example")
    assert bad["posture_grade"] == "fail"


def test_wikijs_kb_auditor_pass_and_fail():
    ok = m_wiki.evaluate_posture({k: True for k, *_ in m_wiki.CHECKS}, deployment_name="wiki-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_wiki.evaluate_posture({}, deployment_name="wiki-open-example")
    assert bad["posture_grade"] == "fail"


def test_ntfy_alert_broker_auditor_pass_and_fail():
    ok = m_ntfy.evaluate_posture({k: True for k, *_ in m_ntfy.CHECKS}, deployment_name="ntfy-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_ntfy.evaluate_posture({}, deployment_name="ntfy-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_doh, m_shop, m_wiki, m_ntfy):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_google_doh_caa_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
