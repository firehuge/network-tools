"""Tests for Firewall v3160 (FWV201A-FWV201D): Live RIPE RIS-Peers + XMPP/Bareos/ChirpStack FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_bacula_bareos_urbackup_backup_agent_fw_auditor as m_bak,
    fw_enterprise_chirpstack_thingsboard_zoneminder_iot_vms_fw_auditor as m_iot,
    fw_enterprise_ejabberd_prosody_openfire_xmpp_fw_auditor as m_xmpp,
    fw_enterprise_ripe_ris_peers_collector_fw_auditor as m_ris,
)


def test_ripe_ris_peers_live_endpoint_verified():
    rec = m_ris.fetch_ripe_ris_peers("1.1.1.0/24")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["rrc_count"] >= 10
    assert rec["total_peers"] >= 100
    res = m_ris.evaluate_ris_peers_posture(rec)
    assert res["schema"] == "mmit.fw.ripe_ris_peers.v1"
    assert res["posture_grade"] == "pass"


def test_ripe_ris_peers_offline_fail_scoring():
    bad = {"ok": True, "target_resource": "198.51.100.0/24", "rrc_count": 2, "total_peers": 5}
    res = m_ris.evaluate_ris_peers_posture(bad, min_rrc_threshold=10)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "ris_collector_rrc_below_threshold" in codes
    assert "ris_collector_peer_count_low" in codes


def test_xmpp_federation_auditor_pass_and_fail():
    ok = m_xmpp.evaluate_posture({k: True for k, *_ in m_xmpp.CHECKS}, deployment_name="xmpp-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_xmpp.evaluate_posture({}, deployment_name="xmpp-open-example")
    assert bad["posture_grade"] == "fail"


def test_backup_agent_auditor_pass_and_fail():
    ok = m_bak.evaluate_posture({k: True for k, *_ in m_bak.CHECKS}, deployment_name="backup-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_bak.evaluate_posture({}, deployment_name="backup-open-example")
    assert bad["posture_grade"] == "fail"


def test_iot_vms_auditor_pass_and_fail():
    ok = m_iot.evaluate_posture({k: True for k, *_ in m_iot.CHECKS}, deployment_name="iot-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_iot.evaluate_posture({}, deployment_name="iot-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_ris, m_xmpp, m_bak, m_iot):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_ripe_ris_peers_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
