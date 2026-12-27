"""Tests for Firewall v3040 (FWV189A-FWV189D) — Live RIPE Stat Allocation-History + Metabase/Listmonk/Umami FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_listmonk_mautic_postal_keila_campaign_fw_auditor as m_camp,
    fw_enterprise_metabase_redash_superset_lightdash_bi_fw_auditor as m_bian,
    fw_enterprise_ripe_allocation_history_bogon_auditor as m_aloc,
    fw_enterprise_umami_plausible_matomo_posthog_analytics_fw_auditor as m_anly,
)


def test_fwv189a_ripe_allocation_history_offline_pass_and_bogon() -> None:
    res_ok = m_aloc.audit_policy({
        "prefix": "192.0.2.0/24",
        "expected_rir": "ARIN",
        "live": False,
        "snapshot": {
            "results": {
                "ARIN": [{"resource": "192.0.2.0/24", "status": "ASSIGNED", "timelines": [{"starttime": "2015-01-01T00:00:00", "endtime": "2026-12-26T00:00:00"}]}],
            },
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["active_rirs"] == ["ARIN"]
    assert res_ok["latest_status"] == "ASSIGNED"

    res_bogon = m_aloc.audit_policy({
        "prefix": "198.51.100.0/24",
        "expected_rir": "RIPE",
        "live": False,
        "snapshot": {
            "results": {
                "IANA": [{"resource": "198.0.0.0/8", "status": "IANA - RESERVED", "timelines": []}],
            },
        },
    })
    assert res_bogon["status"] == "fail"
    assert {"ALOC-02", "ALOC-04", "ALOC-05"}.issubset({f["check_id"] for f in res_bogon["findings"]})


def test_fwv189a_ripe_allocation_history_live_1_1_1_0() -> None:
    res = m_aloc.audit_policy({
        "prefix": "1.1.1.0/24",
        "expected_rir": "APNIC",
        "live": True,
    })
    assert res["live_queried"] is True
    assert "APNIC" in res["active_rirs"]
    assert res["latest_status"] == "ASSIGNED"
    assert res["status"] == "pass"
    assert "FWV189A" in m_aloc.render_markdown(res)


def test_fwv189b_metabase_bi_fw_auditor() -> None:
    bad = (
        "rule b1 from untrust to bi-tier service tcp-8088 superset action allow log-end no\n"
        "rule b2 from bi-tier to oltp-prod-db action allow\n"
        "rule b3 from bi-tier to mgmt-vlan action allow\n"
        "rule b4 from bi-tier to untrust destination any action allow\n"
        "rule b5 from user-vlan to bi-tier service metabase-http action allow\n"
    )
    res_bad = m_bian.audit_policy({"device": "fw-bian-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_bian.audit_policy({"device": "fw-bian-01", "config_text": "rule ok from sso-proxy to bi-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv189c_listmonk_campaign_fw_auditor() -> None:
    bad = (
        "rule c1 from untrust to campaign-tier service tcp-9000 listmonk action allow log-end no\n"
        "rule c2 from untrust to campaign-mta service smtp-25 open-relay action allow\n"
        "rule c3 from campaign-tier to mgmt-vlan action allow\n"
        "rule c4 from campaign-tier to untrust destination any action allow\n"
        "rule c5 from user-vlan to campaign-tier service listmonk-http action allow\n"
    )
    res_bad = m_camp.audit_policy({"device": "fw-camp-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_camp.audit_policy({"device": "fw-camp-01", "config_text": "rule ok from sso-proxy to campaign-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv189d_umami_analytics_fw_auditor() -> None:
    bad = (
        "rule a1 from untrust to analytics-dmz service posthog-admin action allow log-end no\n"
        "rule a2 from user-vlan to analytics-db service clickhouse-8123 action allow\n"
        "rule a3 from analytics-dmz to mgmt-vlan action allow\n"
        "rule a4 from analytics-dmz to untrust destination any action allow\n"
        "rule a5 from user-vlan to analytics-dmz service umami-http action allow\n"
    )
    res_bad = m_anly.audit_policy({"device": "fw-anly-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_anly.audit_policy({"device": "fw-anly-01", "config_text": "rule ok from waf-proxy to analytics-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3040_ui_and_markdown_routes() -> None:
    for mod in (m_aloc, m_bian, m_camp, m_anly):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
