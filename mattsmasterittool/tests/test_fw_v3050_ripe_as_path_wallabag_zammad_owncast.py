"""Tests for Firewall v3050 (FWV190A-FWV190D) — Live RIPE Stat AS-Path-Length + Wallabag/Zammad/Owncast FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_owncast_peertube_azuracast_icecast_broadcast_fw_auditor as m_bcst,
    fw_enterprise_ripe_as_path_length_prepend_auditor as m_aspl,
    fw_enterprise_wallabag_miniflux_freshrss_linkding_reader_fw_auditor as m_rdrs,
    fw_enterprise_zammad_chatwoot_calcom_helpdesk_fw_auditor as m_hdsk,
)


def test_fwv190a_ripe_as_path_length_offline_pass_and_prepend() -> None:
    res_ok = m_aspl.audit_policy({
        "asn": 64512,
        "max_avg_stripped_hops": 4.5,
        "max_unstripped_hops": 12,
        "live": False,
        "snapshot": {
            "stats": [
                {"number": 0, "stripped": {"min": 2, "max": 4, "avg": 2.8}, "unstripped": {"min": 2, "max": 5, "avg": 3.0}},
            ],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["global_avg_stripped_hops"] == 2.8

    res_bad = m_aspl.audit_policy({
        "asn": 64513,
        "max_avg_stripped_hops": 4.0,
        "max_unstripped_hops": 10,
        "live": False,
        "snapshot": {
            "stats": [
                {"number": 0, "stripped": {"min": 4, "max": 8, "avg": 5.6}, "unstripped": {"min": 4, "max": 16, "avg": 9.0}},
            ],
        },
    })
    assert res_bad["status"] == "fail"
    assert {"ASPL-03", "ASPL-04"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv190a_ripe_as_path_length_live_as6661() -> None:
    res = m_aspl.audit_policy({
        "asn": 6661,
        "max_avg_stripped_hops": 6.0,
        "max_unstripped_hops": 20,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["collector_count"] >= 10
    assert res["global_avg_stripped_hops"] > 1.0
    assert res["status"] == "pass"
    assert "FWV190A" in m_aspl.render_markdown(res)


def test_fwv190b_wallabag_reader_fw_auditor() -> None:
    bad = (
        "rule r1 from untrust to reader-dmz service miniflux action allow log-end no\n"
        "rule r2 from reader-dmz to mgmt-vlan action allow\n"
        "rule r3 from user-vlan to reader-db service pg-5432 action allow\n"
        "rule r4 from reader-dmz to untrust service any action allow\n"
        "rule r5 from user-vlan to reader-dmz service wallabag-http action allow\n"
    )
    res_bad = m_rdrs.audit_policy({"device": "fw-rdrs-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_rdrs.audit_policy({"device": "fw-rdrs-01", "config_text": "rule ok from sso-proxy to reader-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv190c_zammad_helpdesk_fw_auditor() -> None:
    bad = (
        "rule h1 from untrust to helpdesk-dmz service zammad action allow log-end no\n"
        "rule h2 from helpdesk-dmz to mgmt-vlan action allow\n"
        "rule h3 from user-vlan to helpdesk-db service es-9200 action allow\n"
        "rule h4 from helpdesk-dmz to untrust destination any action allow\n"
        "rule h5 from user-vlan to helpdesk-dmz service zammad-http action allow\n"
    )
    res_bad = m_hdsk.audit_policy({"device": "fw-hdsk-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_hdsk.audit_policy({"device": "fw-hdsk-01", "config_text": "rule ok from waf-proxy to helpdesk-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv190d_owncast_broadcast_fw_auditor() -> None:
    bad = (
        "rule b1 from untrust to broadcast-dmz service rtmp-1935 action allow log-end no\n"
        "rule b2 from broadcast-dmz to mgmt-vlan action allow\n"
        "rule b3 from untrust to broadcast-dmz service owncast-admin action allow\n"
        "rule b4 from broadcast-dmz to untrust destination any action allow\n"
        "rule b5 from user-vlan to broadcast-dmz service owncast-http action allow\n"
    )
    res_bad = m_bcst.audit_policy({"device": "fw-bcst-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_bcst.audit_policy({"device": "fw-bcst-01", "config_text": "rule ok from studio-vpn to broadcast-dmz service rtmps-1936 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3050_ui_and_markdown_routes() -> None:
    for mod in (m_aspl, m_rdrs, m_hdsk, m_bcst):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
