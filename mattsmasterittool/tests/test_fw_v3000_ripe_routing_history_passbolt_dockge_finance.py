"""Tests for Firewall v3000 (FWV185A-FWV185D) — Live RIPE Stat Routing-History + Passbolt/Dockge/Finance FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_actual_firefly_invoiceninja_finance_fw_auditor as m_fin,
    fw_enterprise_dockge_komodo_yacht_container_ui_fw_auditor as m_ctui,
    fw_enterprise_passbolt_keepassxc_padloc_cred_vault_fw_auditor as m_cvlt,
    fw_enterprise_ripe_bgp_routing_history_hijack_auditor as m_rhist,
)


def test_fwv185a_ripe_routing_history_offline_pass_and_hijack() -> None:
    res_ok = m_rhist.audit_policy({
        "prefix": "192.0.2.0/24",
        "allowed_origin_asns": [64512],
        "live": False,
        "snapshot": {
            "by_origin": [{
                "origin": "64512",
                "prefixes": [{"prefix": "192.0.2.0/24", "timelines": [{"full_peers_seeing": 310.0}]}],
            }],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["observed_origins"] == [64512]
    assert res_ok["unauthorized_origins"] == []

    res_hijack = m_rhist.audit_policy({
        "prefix": "198.51.100.0/24",
        "allowed_origin_asns": [64512],
        "live": False,
        "snapshot": {
            "by_origin": [
                {"origin": "64512", "prefixes": [{"prefix": "198.51.100.0/24", "timelines": [{"full_peers_seeing": 300.0}]}]},
                {"origin": "64599", "prefixes": [{"prefix": "198.51.100.0/24", "timelines": [{"full_peers_seeing": 25.0}]}]},
            ],
        },
    })
    assert res_hijack["status"] == "fail"
    assert res_hijack["unauthorized_origins"] == [64599]
    assert "RHIST-03" in {f["check_id"] for f in res_hijack["findings"]}


def test_fwv185a_ripe_routing_history_live_1_1_1_0_24() -> None:
    res = m_rhist.audit_policy({
        "prefix": "1.1.1.0/24",
        "allowed_origin_asns": [13335],
        "starttime": "2026-12-01T00:00:00",
        "live": True,
    })
    assert res["live_queried"] is True
    assert 13335 in res["observed_origins"]
    assert res["timeline_samples"] >= 1
    assert res["peak_full_peers"] >= 100.0
    assert "FWV185A" in m_rhist.render_markdown(res)


def test_fwv185b_passbolt_cred_vault_fw_auditor() -> None:
    bad = (
        "rule c1 from untrust to vault-tier service passbolt action allow log-end no\n"
        "rule c2 from user-vlan to vault-tier service keepassxc-http action allow\n"
        "rule c3 from user-vlan to vault-db service mysql-3306 action allow\n"
        "rule c4 from vault-tier to untrust destination any action allow\n"
        "rule c5 from guest-vlan to vault-tier action allow\n"
    )
    res_bad = m_cvlt.audit_policy({"device": "fw-vault-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_cvlt.audit_policy({"device": "fw-vault-01", "config_text": "rule ok from vpn-pool to vault-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv185c_dockge_komodo_container_ui_fw_auditor() -> None:
    bad = (
        "rule d1 from untrust to container-mgmt service tcp-5001 dockge action allow log-end no\n"
        "rule d2 from container-mgmt to app-tier service docker-2375 action allow\n"
        "rule d3 from untrust to app-tier service tcp-8120 komodo-periphery action allow\n"
        "rule d4 from container-mgmt to untrust destination any action allow\n"
        "rule d5 from user-vlan to container-mgmt action allow\n"
    )
    res_bad = m_ctui.audit_policy({"device": "fw-ct-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_ctui.audit_policy({"device": "fw-ct-01", "config_text": "rule ok from admin-bastion to container-mgmt service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv185d_actual_firefly_finance_fw_auditor() -> None:
    bad = (
        "rule f1 from untrust to finance-dmz service tcp-5006 actual-budget action allow log-end no\n"
        "rule f2 from untrust to finance-dmz service bank-webhook-http action allow\n"
        "rule f3 from finance-dmz to corp-lan action allow\n"
        "rule f4 from finance-dmz to untrust destination any action allow\n"
        "rule f5 from user-vlan to finance-db service pg-5432 action allow\n"
    )
    res_bad = m_fin.audit_policy({"device": "fw-fin-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_fin.audit_policy({"device": "fw-fin-01", "config_text": "rule ok from vpn-finance to finance-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3000_ui_and_markdown_routes() -> None:
    for mod in (m_rhist, m_cvlt, m_ctui, m_fin):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
