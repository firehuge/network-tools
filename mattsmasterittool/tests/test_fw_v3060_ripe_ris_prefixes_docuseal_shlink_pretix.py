"""Tests for Firewall v3060 (FWV191A-FWV191D) — Live RIPE Stat RIS-Prefixes + DocuSeal/Shlink/Pretix FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_docuseal_opensign_signwell_esign_fw_auditor as m_esgn,
    fw_enterprise_pretix_alfio_mobilizon_ticketing_fw_auditor as m_tckt,
    fw_enterprise_ripe_ris_prefixes_transit_leak_auditor as m_risp,
    fw_enterprise_shlink_yourls_kutt_dub_url_shortener_fw_auditor as m_urls,
)


def test_fwv191a_ripe_ris_prefixes_offline_pass_and_stub_leak() -> None:
    res_ok = m_risp.audit_policy({
        "asn": 64512,
        "stub_as_expected": True,
        "require_ipv6": True,
        "live": False,
        "snapshot": {
            "counts": {
                "v4": {"originating": 4, "transiting": 0},
                "v6": {"originating": 1, "transiting": 0},
            },
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["v4_originating"] == 4
    assert res_ok["v6_originating"] == 1

    res_leak = m_risp.audit_policy({
        "asn": 64513,
        "stub_as_expected": True,
        "require_ipv6": True,
        "live": False,
        "snapshot": {
            "counts": {
                "v4": {"originating": 2, "transiting": 19},
                "v6": {"originating": 0, "transiting": 0},
            },
        },
    })
    assert res_leak["status"] == "fail"
    assert {"RISP-03", "RISP-05"}.issubset({f["check_id"] for f in res_leak["findings"]})


def test_fwv191a_ripe_ris_prefixes_live_as6661() -> None:
    res = m_risp.audit_policy({
        "asn": 6661,
        "stub_as_expected": False,
        "require_ipv6": True,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["v4_originating"] >= 5
    assert res["v6_originating"] >= 1
    assert res["status"] == "pass"
    assert "FWV191A" in m_risp.render_markdown(res)


def test_fwv191b_docuseal_esign_fw_auditor() -> None:
    bad = (
        "rule e1 from untrust to esign-dmz service docuseal action allow log-end no\n"
        "rule e2 from esign-dmz to mgmt-vlan action allow\n"
        "rule e3 from user-vlan to esign-db service pg-5432 action allow\n"
        "rule e4 from esign-dmz to untrust destination any action allow\n"
        "rule e5 from user-vlan to esign-dmz service docuseal-http action allow\n"
    )
    res_bad = m_esgn.audit_policy({"device": "fw-esgn-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_esgn.audit_policy({"device": "fw-esgn-01", "config_text": "rule ok from waf-proxy to esign-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv191c_shlink_url_shortener_fw_auditor() -> None:
    bad = (
        "rule u1 from untrust to shortener-dmz service shlink-admin action allow log-end no\n"
        "rule u2 from shortener-dmz to mgmt-vlan action allow\n"
        "rule u3 from user-vlan to shortener-db service redis-6379 action allow\n"
        "rule u4 from shortener-dmz to untrust destination any action allow\n"
        "rule u5 from user-vlan to shortener-dmz service shlink-http action allow\n"
    )
    res_bad = m_urls.audit_policy({"device": "fw-urls-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_urls.audit_policy({"device": "fw-urls-01", "config_text": "rule ok from waf-proxy to shortener-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv191d_pretix_ticketing_fw_auditor() -> None:
    bad = (
        "rule t1 from untrust to ticketing-dmz service pretix-admin action allow log-end no\n"
        "rule t2 from ticketing-dmz to mgmt-vlan action allow\n"
        "rule t3 from user-vlan to ticketing-db service redis-6379 action allow\n"
        "rule t4 from ticketing-dmz to untrust destination any action allow\n"
        "rule t5 from user-vlan to ticketing-dmz service pretix-http action allow\n"
    )
    res_bad = m_tckt.audit_policy({"device": "fw-tckt-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_tckt.audit_policy({"device": "fw-tckt-01", "config_text": "rule ok from waf-proxy to ticketing-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3060_ui_and_markdown_routes() -> None:
    for mod in (m_risp, m_esgn, m_urls, m_tckt):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
