"""Tests for Firewall v2990 (FWV184A-FWV184D) — Live RIPE Stat Visibility + Paperless/IoT-NVR/OpenProject FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_homeassistant_openhab_zigbee2mqtt_frigate_iot_fw_auditor as m_iot,
    fw_enterprise_openproject_plane_taiga_vikunja_pm_tracker_fw_auditor as m_pm,
    fw_enterprise_paperless_bookstack_outline_karakeep_wiki_dms_fw_auditor as m_wiki,
    fw_enterprise_ripe_bgp_visibility_rrc_perimeter_auditor as m_vis,
)


def test_fwv184a_ripe_visibility_offline_pass_and_blackhole() -> None:
    res_ok = m_vis.audit_policy({
        "prefix": "192.0.2.0/24",
        "min_visibility_pct": 95.0,
        "min_rrcs": 2,
        "live": False,
        "snapshot": {
            "visibilities": [
                {"probe": {"name": "RRC00"}, "ipv4_full_table_peer_count": 40, "ipv4_full_table_peers_not_seeing": [], "ipv6_full_table_peer_count": 0, "ipv6_full_table_peers_not_seeing": []},
                {"probe": {"name": "RRC01"}, "ipv4_full_table_peer_count": 30, "ipv4_full_table_peers_not_seeing": [], "ipv6_full_table_peer_count": 0, "ipv6_full_table_peers_not_seeing": []},
            ],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["visibility_pct"] == 100.0
    assert res_ok["rrc_count"] == 2

    res_bad = m_vis.audit_policy({
        "prefix": "198.51.100.0/24",
        "min_visibility_pct": 95.0,
        "live": False,
        "snapshot": {
            "visibilities": [
                {"probe": {"name": "RRC00"}, "ipv4_full_table_peer_count": 20, "ipv4_full_table_peers_not_seeing": ["p1", "p2", "p3", "p4", "p5", "p6"], "ipv6_full_table_peer_count": 0, "ipv6_full_table_peers_not_seeing": []},
            ],
        },
    })
    assert res_bad["status"] == "fail"
    assert res_bad["visibility_pct"] == 70.0
    assert "VIS-03" in {f["check_id"] for f in res_bad["findings"]}


def test_fwv184a_ripe_visibility_live_1_1_1_0_24() -> None:
    res = m_vis.audit_policy({"prefix": "1.1.1.0/24", "min_visibility_pct": 90.0, "live": True})
    assert res["live_queried"] is True
    assert res["rrc_count"] >= 10
    assert res["full_table_peers"] >= 100
    assert res["visibility_pct"] >= 90.0
    assert res["status"] in ("pass", "warn")
    assert "FWV184A" in m_vis.render_markdown(res)


def test_fwv184b_paperless_wiki_dms_fw_auditor() -> None:
    bad = (
        "rule w1 from untrust to wiki-tier service tcp-6875 bookstack action allow log-end no\n"
        "rule w2 from wiki-tier to mgmt-vlan action allow\n"
        "rule w3 from edge-proxy to wiki-tier service paperless-http action allow\n"
        "rule w4 from wiki-tier to untrust destination any action allow\n"
        "rule w5 from user-vlan to wiki-tier service paperless-smb action allow\n"
    )
    res_bad = m_wiki.audit_policy({"device": "fw-dms-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_wiki.audit_policy({"device": "fw-dms-01", "config_text": "rule ok from sso-proxy to wiki-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv184c_homeassistant_iot_nvr_fw_auditor() -> None:
    bad = (
        "rule i1 from untrust to iot-vlan service tcp-8123 home-assistant action allow log-end no\n"
        "rule i2 from iot-vlan to corp-lan action allow\n"
        "rule i3 from iot-vlan to app-tier service mqtt-1883 action allow\n"
        "rule i4 from camera-vlan to untrust destination any action allow\n"
        "rule i5 from user-vlan to camera-vlan service rtsp-554 action allow\n"
    )
    res_bad = m_iot.audit_policy({"device": "fw-iot-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_iot.audit_policy({"device": "fw-iot-01", "config_text": "rule ok from nvr-host to camera-vlan service rtsp-554 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv184d_openproject_pm_tracker_fw_auditor() -> None:
    bad = (
        "rule p1 from untrust to pm-tier service tcp-3456 vikunja action allow log-end no\n"
        "rule p2 from pm-tier to mgmt-vlan action allow\n"
        "rule p3 from edge-proxy to pm-tier service openproject-http action allow\n"
        "rule p4 from pm-tier to untrust destination any action allow\n"
        "rule p5 from user-vlan to pm-db service pg-5432 action allow\n"
    )
    res_bad = m_pm.audit_policy({"device": "fw-pm-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_pm.audit_policy({"device": "fw-pm-01", "config_text": "rule ok from sso-proxy to pm-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v2990_ui_and_markdown_routes() -> None:
    for mod in (m_vis, m_wiki, m_iot, m_pm):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
