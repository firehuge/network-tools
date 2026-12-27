"""Tests for Firewall v2980 (FWV183A-FWV183D) — Live RIPE Stat DNS-Chain + MediaMTX/Stalwart/Uptime-Kuma FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_mediamtx_antmedia_ovenmedia_wowza_streaming_fw_auditor as m_strm,
    fw_enterprise_ripe_dns_chain_resolution_perimeter_auditor as m_dnsc,
    fw_enterprise_stalwart_mailcow_mailu_posteio_mail_stack_fw_auditor as m_mail,
    fw_enterprise_uptime_kuma_gatus_statping_kener_prober_fw_auditor as m_prb,
)


def test_fwv183a_ripe_dns_chain_offline_pass_and_fail() -> None:
    res_ok = m_dnsc.audit_policy({
        "domain": "example.com",
        "min_authoritative_ns": 2,
        "expected_ns_suffix": "example.net",
        "live": False,
        "snapshot": {
            "forward_nodes": {"example.com": ["192.0.2.10", "2001:db8::10"]},
            "authoritative_nameservers": ["ns1.example.net", "ns2.example.net"],
            "nameservers": ["198.51.100.53"],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["forward_ip_count"] == 2
    assert res_ok["authoritative_ns_count"] == 2

    res_bad = m_dnsc.audit_policy({
        "domain": "example.org",
        "min_authoritative_ns": 2,
        "expected_ns_suffix": "example.net",
        "live": False,
        "snapshot": {
            "forward_nodes": {},
            "authoritative_nameservers": ["ns1.rogue.example"],
            "nameservers": [],
        },
    })
    assert res_bad["status"] == "fail"
    ids = {f["check_id"] for f in res_bad["findings"]}
    assert {"DNSCH-02", "DNSCH-03", "DNSCH-04", "DNSCH-05"}.issubset(ids)


def test_fwv183a_ripe_dns_chain_live_example_com() -> None:
    res = m_dnsc.audit_policy({"domain": "example.com", "min_authoritative_ns": 2, "live": True})
    assert res["live_queried"] is True
    assert res["status"] == "pass"
    assert res["forward_ip_count"] >= 1
    assert res["authoritative_ns_count"] >= 2
    md = m_dnsc.render_markdown(res)
    assert "FWV183A" in md and "example.com" in md


def test_fwv183b_mediamtx_streaming_fw_auditor() -> None:
    bad = (
        "rule s1 from untrust to media-dmz service tcp-9997 mediamtx-api action allow log-end no\n"
        "rule s2 from untrust to media-dmz service rtsp-554 mediamtx action allow\n"
        "rule s3 from untrust to media-dmz service http-8888 whip-plain action allow\n"
        "rule s4 from media-dmz to untrust destination any action allow\n"
        "rule s5 from untrust to media-dmz service webrtc-any-udp action allow\n"
    )
    res_bad = m_strm.audit_policy({"device": "fw-edge-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_strm.audit_policy({"device": "fw-edge-01", "config_text": "rule ok from encoder-vlan to media-dmz service rtmps-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv183c_stalwart_mailcow_mail_stack_fw_auditor() -> None:
    bad = (
        "rule m1 from untrust to mail-dmz service tcp-4190 stalwart-admin action allow log-end no\n"
        "rule m2 from untrust to mail-dmz service pop3-110 action allow\n"
        "rule m3 from user-vlan to untrust service smtp-25 action allow\n"
        "rule m4 from mail-dmz to corp-lan destination any action allow\n"
        "rule m5 from guest-vlan to mail-dmz service smtp-25 action allow\n"
    )
    res_bad = m_mail.audit_policy({"device": "fw-mail-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_mail.audit_policy({"device": "fw-mail-01", "config_text": "rule ok from untrust to mail-dmz service imaps-993 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv183d_uptime_kuma_gatus_prober_fw_auditor() -> None:
    bad = (
        "rule p1 from untrust to prober-tier service tcp-3001 uptime-kuma action allow log-end no\n"
        "rule p2 from prober-tier to mgmt-vlan action allow\n"
        "rule p3 from prober-tier to untrust service webhook-http-80 action allow\n"
        "rule p4 from prober-tier to untrust destination any action allow\n"
        "rule p5 from prober-tier to app-tier service docker-2375 action allow\n"
    )
    res_bad = m_prb.audit_policy({"device": "fw-mon-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_prb.audit_policy({"device": "fw-mon-01", "config_text": "rule ok from prober-tier to status-targets service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v2980_ui_and_markdown_routes() -> None:
    for mod in (m_dnsc, m_strm, m_mail, m_prb):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
