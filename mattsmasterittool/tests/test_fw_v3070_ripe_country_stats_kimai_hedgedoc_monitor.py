"""Tests for Firewall v3070 (FWV192A-FWV192D) — Live RIPE Stat Country-Resource-Stats + Kimai/HedgeDoc/changedetection FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_changedetection_urlwatch_visualping_monitor_fw_auditor as m_wmon,
    fw_enterprise_hedgedoc_joplin_silverbullet_trilium_notes_fw_auditor as m_note,
    fw_enterprise_kimai_solidtime_wakapi_timetracking_fw_auditor as m_time,
    fw_enterprise_ripe_country_resource_stats_geo_audit as m_crst,
)


def test_fwv192a_ripe_country_resource_stats_offline_pass_and_blackout() -> None:
    res_ok = m_crst.audit_policy({
        "country_code": "LU",
        "min_asns_ris": 10,
        "min_ipv6_ratio_pct": 5.0,
        "live": False,
        "snapshot": {
            "stats": [{"v4_prefixes_ris": 1500, "v6_prefixes_ris": 250, "asns_ris": 95}],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["asns_ris"] == 95
    assert res_ok["ipv6_prefix_ratio_pct"] > 10.0

    res_bad = m_crst.audit_policy({
        "country_code": "ZZ",
        "min_asns_ris": 5,
        "live": False,
        "snapshot": {"stats": []},
    })
    assert res_bad["status"] == "fail"
    assert {"CRST-02", "CRST-03"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv192a_ripe_country_resource_stats_live_lu() -> None:
    res = m_crst.audit_policy({
        "country_code": "LU",
        "min_asns_ris": 20,
        "min_ipv6_ratio_pct": 5.0,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["v4_prefixes_ris"] >= 500
    assert res["v6_prefixes_ris"] >= 50
    assert res["asns_ris"] >= 20
    assert res["status"] == "pass"
    assert "FWV192A" in m_crst.render_markdown(res)


def test_fwv192b_kimai_timetracking_fw_auditor() -> None:
    bad = (
        "rule t1 from untrust to timetrack-dmz service tcp-8001 kimai action allow log-end no\n"
        "rule t2 from timetrack-dmz to mgmt-vlan action allow\n"
        "rule t3 from user-vlan to timetrack-db service mysql-3306 action allow\n"
        "rule t4 from timetrack-dmz to untrust destination any action allow\n"
        "rule t5 from user-vlan to timetrack-dmz service kimai-http action allow\n"
    )
    res_bad = m_time.audit_policy({"device": "fw-time-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_time.audit_policy({"device": "fw-time-01", "config_text": "rule ok from sso-proxy to timetrack-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv192c_hedgedoc_notes_fw_auditor() -> None:
    bad = (
        "rule n1 from untrust to notes-dmz service hedgedoc action allow log-end no\n"
        "rule n2 from notes-dmz to mgmt-vlan action allow\n"
        "rule n3 from user-vlan to notes-db service pg-5432 action allow\n"
        "rule n4 from notes-dmz to untrust destination any action allow\n"
        "rule n5 from user-vlan to notes-dmz service hedgedoc-http action allow\n"
    )
    res_bad = m_note.audit_policy({"device": "fw-note-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_note.audit_policy({"device": "fw-note-01", "config_text": "rule ok from sso-proxy to notes-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv192d_changedetection_monitor_fw_auditor() -> None:
    bad = (
        "rule w1 from untrust to watcher-dmz service changedetection action allow log-end no\n"
        "rule w2 from watcher-dmz to mgmt-vlan action allow\n"
        "rule w3 from user-vlan to watcher-browser service cdp-3000 action allow\n"
        "rule w4 from watcher-dmz to untrust service any action allow\n"
        "rule w5 from user-vlan to watcher-dmz service changedetection-http action allow\n"
    )
    res_bad = m_wmon.audit_policy({"device": "fw-wmon-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_wmon.audit_policy({"device": "fw-wmon-01", "config_text": "rule ok from sso-proxy to watcher-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3070_ui_and_markdown_routes() -> None:
    for mod in (m_crst, m_time, m_note, m_wmon):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
