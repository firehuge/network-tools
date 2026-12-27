"""Tests for Firewall v3020 (FWV187A-FWV187D) — Live RIPE Stat Country-ASNs + Nebula/Calibre/Homebox FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_calibre_kavita_komga_ebook_library_fw_auditor as m_elib,
    fw_enterprise_homebox_grocy_mealie_tandoor_facility_ops_fw_auditor as m_fops,
    fw_enterprise_nebula_ztnet_overlay_lighthouse_fw_auditor as m_ovly,
    fw_enterprise_ripe_country_asns_national_edge_auditor as m_casn,
)


def test_fwv187a_ripe_country_asns_offline_pass_and_missing_peer() -> None:
    res_ok = m_casn.audit_policy({
        "country": "LU",
        "expected_peer_asns": [64512],
        "min_routed_ratio_pct": 50.0,
        "live": False,
        "snapshot": {
            "countries": [{
                "resource": "lu",
                "stats": {"registered": 100, "routed": 82},
                "routed": "{AsnSingle(64512), AsnSingle(64513)}",
            }],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["routed_ratio_pct"] == 82.0
    assert res_ok["missing_peer_asns"] == []

    res_bad = m_casn.audit_policy({
        "country": "LU",
        "expected_peer_asns": [64599],
        "min_routed_ratio_pct": 60.0,
        "live": False,
        "snapshot": {
            "countries": [{
                "resource": "lu",
                "stats": {"registered": 100, "routed": 40},
                "routed": "{AsnSingle(64512)}",
            }],
        },
    })
    assert res_bad["status"] == "fail"
    assert res_bad["missing_peer_asns"] == [64599]
    assert {"CASN-03", "CASN-04"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv187a_ripe_country_asns_live_lu() -> None:
    res = m_casn.audit_policy({
        "country": "LU",
        "expected_peer_asns": [6661],
        "min_routed_ratio_pct": 50.0,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["status"] == "pass"
    assert res["routed_asns"] >= 50
    assert res["missing_peer_asns"] == []
    assert "FWV187A" in m_casn.render_markdown(res)


def test_fwv187b_nebula_overlay_fw_auditor() -> None:
    bad = (
        "rule o1 from untrust to lighthouse-dmz service ztnet-3000 action allow log-end no\n"
        "rule o2 from overlay-mesh to mgmt-vlan action allow\n"
        "rule o3 from app-tier to lighthouse-dmz service nebula-ca-http action allow\n"
        "rule o4 from lighthouse-dmz to untrust destination any action allow\n"
        "rule o5 from guest-vlan to lighthouse-dmz action allow\n"
    )
    res_bad = m_ovly.audit_policy({"device": "fw-ovly-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_ovly.audit_policy({"device": "fw-ovly-01", "config_text": "rule ok from untrust to lighthouse-dmz service udp-4242 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv187c_calibre_library_fw_auditor() -> None:
    bad = (
        "rule l1 from untrust to library-dmz service tcp-8083 calibre-web action allow log-end no\n"
        "rule l2 from library-dmz to mgmt-vlan action allow\n"
        "rule l3 from user-vlan to library-dmz service opds-http-plain action allow\n"
        "rule l4 from library-dmz to untrust destination any action allow\n"
        "rule l5 from user-vlan to library-nas service nfs-2049 action allow\n"
    )
    res_bad = m_elib.audit_policy({"device": "fw-lib-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_elib.audit_policy({"device": "fw-lib-01", "config_text": "rule ok from sso-proxy to library-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv187d_homebox_facility_ops_fw_auditor() -> None:
    bad = (
        "rule f1 from untrust to facility-dmz service tcp-7745 homebox action allow log-end no\n"
        "rule f2 from facility-dmz to mgmt-vlan action allow\n"
        "rule f3 from user-vlan to facility-dmz service jetdirect-9100 action allow\n"
        "rule f4 from facility-dmz to untrust destination any action allow\n"
        "rule f5 from guest-vlan to facility-dmz action allow\n"
    )
    res_bad = m_fops.audit_policy({"device": "fw-fops-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_fops.audit_policy({"device": "fw-fops-01", "config_text": "rule ok from sso-proxy to facility-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3020_ui_and_markdown_routes() -> None:
    for mod in (m_casn, m_ovly, m_elib, m_fops):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
