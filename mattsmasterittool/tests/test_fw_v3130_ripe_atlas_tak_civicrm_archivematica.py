"""Tests for Firewall v3130 (FWV198A-FWV198D) — Live RIPE Stat Atlas-Probes + TAK/CiviCRM/Archivematica FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_archivematica_omeka_dspace_oais_fw_auditor as m_oais,
    fw_enterprise_civicrm_givewp_opencollective_donor_fw_auditor as m_donr,
    fw_enterprise_ripe_atlas_probes_visibility_fw_auditor as m_atlp,
    fw_enterprise_tak_server_freetak_meshtastic_cot_fw_auditor as m_takf,
)


def test_fwv198a_ripe_atlas_probes_offline_pass_and_gap() -> None:
    res_ok = m_atlp.audit_policy({
        "asn": "AS64512",
        "min_connected": 2,
        "require_ipv6_probe": True,
        "live": False,
        "snapshot": {
            "probes": [
                {"status_name": "Connected", "is_anchor": True, "tags": ["system-ipv6-capable"]},
                {"status_name": "Connected", "is_anchor": False, "tags": ["system-ipv4-capable"]},
            ]
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["connected_probes"] == 2
    assert res_ok["anchor_count"] == 1

    res_bad = m_atlp.audit_policy({
        "asn": "AS64513",
        "min_connected": 2,
        "require_ipv6_probe": True,
        "live": False,
        "snapshot": {
            "probes": [
                {"status_name": "Disconnected", "is_anchor": False, "tags": ["system-ipv4-capable"]},
            ]
        },
    })
    assert res_bad["status"] == "fail"
    assert {"ATLP-03", "ATLP-04"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv198a_ripe_atlas_probes_live_as3333() -> None:
    res = m_atlp.audit_policy({
        "asn": "AS3333",
        "min_connected": 1,
        "require_ipv6_probe": True,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["total_probes"] >= 10
    assert res["connected_probes"] >= 1
    assert res["status"] == "pass"
    assert "FWV198A" in m_atlp.render_markdown(res)


def test_fwv198b_tak_server_fw_auditor() -> None:
    bad = (
        "rule t1 from untrust to tak-dmz service tak-admin action allow log-end no\n"
        "rule t2 from tak-dmz to mgmt-vlan action allow\n"
        "rule t3 from user-vlan to tak-db service postgis-5432 action allow\n"
        "rule t4 from tak-dmz to untrust destination any action allow\n"
        "rule t5 from user-vlan to tak-dmz service cot-8087-plain action allow\n"
    )
    res_bad = m_takf.audit_policy({"device": "fw-tak-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_takf.audit_policy({"device": "fw-tak-01", "config_text": "rule ok from vpn-zone to tak-dmz service cot-8089-mtls action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv198c_civicrm_donor_fw_auditor() -> None:
    bad = (
        "rule c1 from untrust to donor-dmz service civicrm-admin action allow log-end no\n"
        "rule c2 from donor-dmz to mgmt-vlan action allow\n"
        "rule c3 from user-vlan to donor-db service mysql-3306 action allow\n"
        "rule c4 from donor-dmz to untrust destination any action allow\n"
        "rule c5 from user-vlan to donor-dmz service civicrm-http action allow\n"
    )
    res_bad = m_donr.audit_policy({"device": "fw-donor-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_donr.audit_policy({"device": "fw-donor-01", "config_text": "rule ok from waf-proxy to donor-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv198d_archivematica_oais_fw_auditor() -> None:
    bad = (
        "rule o1 from untrust to oais-dmz service archivematica action allow log-end no\n"
        "rule o2 from oais-dmz to mgmt-vlan action allow\n"
        "rule o3 from user-vlan to oais-db service solr-8983 action allow\n"
        "rule o4 from oais-dmz to untrust destination any action allow\n"
        "rule o5 from user-vlan to oais-dmz service archivematica-http action allow\n"
    )
    res_bad = m_oais.audit_policy({"device": "fw-oais-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_oais.audit_policy({"device": "fw-oais-01", "config_text": "rule ok from sso-vpn to oais-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3130_ui_and_markdown_routes() -> None:
    for mod in (m_atlp, m_takf, m_donr, m_oais):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
