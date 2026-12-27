"""Tests for Firewall v3080 (FWV193A-FWV193D) — Live RIPE Stat BGP-State + Open WebUI/Semaphore/EspoCRM FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_espocrm_twenty_vtiger_orangehrm_erp_fw_auditor as m_crmh,
    fw_enterprise_openwebui_librechat_anythingllm_ai_chat_fw_auditor as m_aich,
    fw_enterprise_ripe_bgp_state_origin_community_auditor as m_bgps,
    fw_enterprise_semaphore_rundeck_stackstorm_runbook_fw_auditor as m_rnbk,
)


def test_fwv193a_ripe_bgp_state_offline_pass_and_moas_rtbh() -> None:
    res_ok = m_bgps.audit_policy({
        "prefix": "192.0.2.0/24",
        "expected_origin_asn": 64512,
        "min_upstreams": 2,
        "live": False,
        "snapshot": {
            "nr_routes": 2,
            "bgp_state": [
                {"path": [64500, 64501, 64512], "community": ["64501:100"]},
                {"path": [64500, 64502, 64512], "community": ["64502:100"]},
            ],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["origin_asns"] == [64512]
    assert res_ok["upstream_transit_count"] == 2

    res_bad = m_bgps.audit_policy({
        "prefix": "198.51.100.0/24",
        "expected_origin_asn": 64512,
        "min_upstreams": 2,
        "live": False,
        "snapshot": {
            "nr_routes": 1,
            "bgp_state": [
                {"path": [64501, 64599], "community": ["65535:666"]},
            ],
        },
    })
    assert res_bad["status"] == "fail"
    assert res_bad["blackhole_routes"] == 1
    assert {"BGPS-03", "BGPS-04", "BGPS-05"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv193a_ripe_bgp_state_live_1_1_1_0() -> None:
    res = m_bgps.audit_policy({
        "prefix": "1.1.1.0/24",
        "expected_origin_asn": 13335,
        "min_upstreams": 2,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["route_count"] >= 50
    assert 13335 in res["origin_asns"]
    assert res["upstream_transit_count"] >= 2
    assert res["status"] == "pass"
    assert "FWV193A" in m_bgps.render_markdown(res)


def test_fwv193b_openwebui_ai_chat_fw_auditor() -> None:
    bad = (
        "rule a1 from untrust to aichat-dmz service openwebui action allow log-end no\n"
        "rule a2 from aichat-dmz to mgmt-vlan action allow\n"
        "rule a3 from user-vlan to ai-backend service ollama-11434 action allow\n"
        "rule a4 from aichat-dmz to untrust destination any action allow\n"
        "rule a5 from user-vlan to aichat-dmz service openwebui-http action allow\n"
    )
    res_bad = m_aich.audit_policy({"device": "fw-aich-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_aich.audit_policy({"device": "fw-aich-01", "config_text": "rule ok from sso-proxy to aichat-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv193c_semaphore_runbook_fw_auditor() -> None:
    bad = (
        "rule r1 from untrust to runbook-tier service rundeck action allow log-end no\n"
        "rule r2 from runbook-tier to any service ssh-22 action allow\n"
        "rule r3 from untrust to runbook-tier service webhook action allow\n"
        "rule r4 from runbook-tier to untrust destination any action allow\n"
        "rule r5 from user-vlan to runbook-tier service winrm-5985 action allow\n"
    )
    res_bad = m_rnbk.audit_policy({"device": "fw-rnbk-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_rnbk.audit_policy({"device": "fw-rnbk-01", "config_text": "rule ok from bastion-vpn to runbook-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv193d_espocrm_hris_fw_auditor() -> None:
    bad = (
        "rule c1 from untrust to crm-hr-dmz service orangehrm action allow log-end no\n"
        "rule c2 from crm-hr-dmz to mgmt-vlan action allow\n"
        "rule c3 from user-vlan to crm-hr-db service mysql-3306 action allow\n"
        "rule c4 from crm-hr-dmz to untrust destination any action allow\n"
        "rule c5 from user-vlan to crm-hr-dmz service espocrm-http action allow\n"
    )
    res_bad = m_crmh.audit_policy({"device": "fw-crmh-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_crmh.audit_policy({"device": "fw-crmh-01", "config_text": "rule ok from sso-proxy to crm-hr-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3080_ui_and_markdown_routes() -> None:
    for mod in (m_bgps, m_aich, m_rnbk, m_crmh):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
