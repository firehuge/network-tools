"""Tests for Firewall v3170 (FWV202A-FWV202D): Live RIPE Address-Space-Usage + Roundcube/BBB/Mahara FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_bigbluebutton_jitsi_meet_webrtc_classroom_fw_auditor as m_bbb,
    fw_enterprise_mahara_piwigo_coppermine_portfolio_gallery_fw_auditor as m_mah,
    fw_enterprise_ripe_address_space_usage_fw_auditor as m_ripe,
    fw_enterprise_roundcube_sogo_snappymail_webmail_fw_auditor as m_mail,
)


def test_ripe_address_space_usage_live_endpoint_verified():
    rec = m_ripe.fetch_ripe_address_space_usage("193.0.0.0/21")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["allocation_count"] >= 1
    assert rec["assigned_ips"] >= 1024
    res = m_ripe.evaluate_address_space_usage(rec)
    assert res["schema"] == "mmit.fw.ripe_address_space_usage.v1"
    assert res["posture_grade"] == "pass"


def test_ripe_address_space_usage_offline_fail_scoring():
    bad = {
        "ok": True,
        "target_prefix": "198.51.100.0/24",
        "allocation_count": 0,
        "assignment_count": 0,
        "assigned_ips": 0,
        "primary_status": "",
    }
    res = m_ripe.evaluate_address_space_usage(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "prefix_missing_rir_allocation" in codes
    assert "prefix_zero_assigned_ips" in codes


def test_roundcube_webmail_auditor_pass_and_fail():
    ok = m_mail.evaluate_posture({k: True for k, *_ in m_mail.CHECKS}, deployment_name="webmail-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_mail.evaluate_posture({}, deployment_name="webmail-open-example")
    assert bad["posture_grade"] == "fail"


def test_bbb_webrtc_auditor_pass_and_fail():
    ok = m_bbb.evaluate_posture({k: True for k, *_ in m_bbb.CHECKS}, deployment_name="bbb-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_bbb.evaluate_posture({}, deployment_name="bbb-open-example")
    assert bad["posture_grade"] == "fail"


def test_mahara_gallery_auditor_pass_and_fail():
    ok = m_mah.evaluate_posture({k: True for k, *_ in m_mah.CHECKS}, deployment_name="gallery-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_mah.evaluate_posture({}, deployment_name="gallery-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_ripe, m_mail, m_bbb, m_mah):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_ripe_addr_usage_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
