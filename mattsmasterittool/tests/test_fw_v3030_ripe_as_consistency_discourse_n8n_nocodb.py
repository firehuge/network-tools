"""Tests for Firewall v3030 (FWV188A-FWV188D) — Live RIPE Stat AS-Routing-Consistency + Discourse/n8n/NocoDB FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_discourse_flarum_nodebb_zulip_forum_fw_auditor as m_frum,
    fw_enterprise_n8n_activepieces_huginn_workflow_fw_auditor as m_wkfl,
    fw_enterprise_nocodb_baserow_grist_teable_lowcode_db_fw_auditor as m_lcdb,
    fw_enterprise_ripe_as_routing_consistency_irr_auditor as m_asrc,
)


def test_fwv188a_ripe_as_routing_consistency_offline_pass_and_unregistered() -> None:
    res_ok = m_asrc.audit_policy({
        "asn": 64512,
        "min_consistency_pct": 85.0,
        "live": False,
        "snapshot": {
            "prefixes": [
                {"prefix": "192.0.2.0/24", "in_bgp": True, "in_whois": True},
                {"prefix": "198.51.100.0/24", "in_bgp": True, "in_whois": True},
            ],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["consistency_pct"] == 100.0
    assert res_ok["bgp_only_unregistered"] == 0

    res_bad = m_asrc.audit_policy({
        "asn": 64513,
        "min_consistency_pct": 85.0,
        "live": False,
        "snapshot": {
            "prefixes": [
                {"prefix": "192.0.2.0/24", "in_bgp": True, "in_whois": True},
                {"prefix": "198.51.100.0/24", "in_bgp": True, "in_whois": False},
                {"prefix": "203.0.113.0/24", "in_bgp": False, "in_whois": True},
            ],
        },
    })
    assert res_bad["status"] == "fail"
    assert res_bad["bgp_only_unregistered"] == 1
    assert res_bad["whois_only_stale"] == 1
    assert {"ASRC-03", "ASRC-04", "ASRC-05"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv188a_ripe_as_routing_consistency_live_as6661() -> None:
    res = m_asrc.audit_policy({
        "asn": 6661,
        "min_consistency_pct": 50.0,
        "max_bgp_only_unregistered": 50,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["total_prefixes"] >= 5
    assert res["consistent_prefixes"] >= 5
    assert res["status"] in ("pass", "warn")
    assert "FWV188A" in m_asrc.render_markdown(res)


def test_fwv188b_discourse_forum_fw_auditor() -> None:
    bad = (
        "rule f1 from untrust to forum-dmz service tcp-9991 zulip-backend action allow log-end no\n"
        "rule f2 from forum-dmz to mgmt-vlan action allow\n"
        "rule f3 from user-vlan to forum-db service redis-6379 action allow\n"
        "rule f4 from forum-dmz to untrust destination any action allow\n"
        "rule f5 from user-vlan to forum-dmz service discourse-http action allow\n"
    )
    res_bad = m_frum.audit_policy({"device": "fw-frum-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_frum.audit_policy({"device": "fw-frum-01", "config_text": "rule ok from waf-proxy to forum-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv188c_n8n_workflow_fw_auditor() -> None:
    bad = (
        "rule w1 from untrust to workflow-tier service tcp-5678 n8n-editor action allow log-end no\n"
        "rule w2 from workflow-tier to mgmt-vlan action allow\n"
        "rule w3 from untrust to workflow-tier service n8n-webhook-http action allow\n"
        "rule w4 from workflow-tier to untrust destination any action allow\n"
        "rule w5 from user-vlan to workflow-db service redis-6379 action allow\n"
    )
    res_bad = m_wkfl.audit_policy({"device": "fw-wkfl-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_wkfl.audit_policy({"device": "fw-wkfl-01", "config_text": "rule ok from sso-proxy to workflow-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv188d_nocodb_lowcode_db_fw_auditor() -> None:
    bad = (
        "rule l1 from untrust to lowcode-dmz service tcp-8484 grist action allow log-end no\n"
        "rule l2 from lowcode-dmz to prod-db-any action allow\n"
        "rule l3 from lowcode-dmz to mgmt-vlan action allow\n"
        "rule l4 from lowcode-dmz to untrust destination any action allow\n"
        "rule l5 from lowcode-dmz to db-tier service pg-plain-5432 action allow\n"
    )
    res_bad = m_lcdb.audit_policy({"device": "fw-lcdb-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_lcdb.audit_policy({"device": "fw-lcdb-01", "config_text": "rule ok from sso-proxy to lowcode-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3030_ui_and_markdown_routes() -> None:
    for mod in (m_asrc, m_frum, m_wkfl, m_lcdb):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
