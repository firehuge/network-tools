"""Tests for Firewall v3010 (FWV186A-FWV186D) — Live RIPE Stat RIR-Geo + Immich/Jellyfin/Penpot FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_immich_photoprism_ente_lychee_dam_fw_auditor as m_dam,
    fw_enterprise_jellyfin_emby_navidrome_audiobookshelf_media_fw_auditor as m_msrv,
    fw_enterprise_penpot_excalidraw_drawio_mermaid_design_fw_auditor as m_dsgn,
    fw_enterprise_ripe_rir_geo_jurisdiction_auditor as m_rgeo,
)


def test_fwv186a_ripe_rir_geo_offline_pass_and_sanctioned() -> None:
    res_ok = m_rgeo.audit_policy({
        "resource": "192.0.2.0/24",
        "allowed_countries": ["US", "CA"],
        "live": False,
        "snapshot": {
            "result_time": "2026-12-25T00:00:00",
            "located_resources": [{"resource": "192.0.2.0/24", "location": "US"}],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["countries"] == ["US"]
    assert res_ok["blocked_hits"] == []

    res_bad = m_rgeo.audit_policy({
        "resource": "198.51.100.0/24",
        "allowed_countries": ["US"],
        "blocked_countries": ["KP", "IR"],
        "live": False,
        "snapshot": {
            "result_time": "2026-12-25T00:00:00",
            "located_resources": [{"resource": "198.51.100.0/24", "location": "IR"}],
        },
    })
    assert res_bad["status"] == "fail"
    assert res_bad["blocked_hits"] == ["IR"]
    assert {"RGEO-03", "RGEO-04"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv186a_ripe_rir_geo_live_1_1_1_0_24() -> None:
    res = m_rgeo.audit_policy({
        "resource": "1.1.1.0/24",
        "allowed_countries": ["AU", "US"],
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["status"] == "pass"
    assert "AU" in res["countries"]
    assert "FWV186A" in m_rgeo.render_markdown(res)


def test_fwv186b_immich_dam_fw_auditor() -> None:
    bad = (
        "rule d1 from untrust to dam-tier service tcp-2283 immich action allow log-end no\n"
        "rule d2 from user-vlan to dam-tier service tcp-3003 immich-ml action allow\n"
        "rule d3 from user-vlan to dam-tier service immich-http action allow\n"
        "rule d4 from dam-tier to untrust destination any action allow\n"
        "rule d5 from user-vlan to dam-db service pg-5432 action allow\n"
    )
    res_bad = m_dam.audit_policy({"device": "fw-dam-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_dam.audit_policy({"device": "fw-dam-01", "config_text": "rule ok from sso-proxy to dam-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv186c_jellyfin_media_fw_auditor() -> None:
    bad = (
        "rule m1 from untrust to media-vlan service tcp-8096 jellyfin action allow log-end no\n"
        "rule m2 from untrust to media-vlan service udp-1900 ssdp-1900 action allow\n"
        "rule m3 from media-vlan to corp-lan action allow\n"
        "rule m4 from media-vlan to untrust destination any action allow\n"
        "rule m5 from guest-vlan to media-vlan action allow\n"
    )
    res_bad = m_msrv.audit_policy({"device": "fw-med-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_msrv.audit_policy({"device": "fw-med-01", "config_text": "rule ok from sso-proxy to media-vlan service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv186d_penpot_design_fw_auditor() -> None:
    bad = (
        "rule g1 from untrust to design-dmz service tcp-9001 penpot action allow log-end no\n"
        "rule g2 from design-dmz to mgmt-vlan action allow\n"
        "rule g3 from user-vlan to design-dmz service excalidraw-ws-plain action allow\n"
        "rule g4 from design-dmz to untrust destination any action allow\n"
        "rule g5 from user-vlan to design-db service pg-5432 action allow\n"
    )
    res_bad = m_dsgn.audit_policy({"device": "fw-dsg-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_dsgn.audit_policy({"device": "fw-dsg-01", "config_text": "rule ok from sso-proxy to design-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3010_ui_and_markdown_routes() -> None:
    for mod in (m_rgeo, m_dam, m_msrv, m_dsgn):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
