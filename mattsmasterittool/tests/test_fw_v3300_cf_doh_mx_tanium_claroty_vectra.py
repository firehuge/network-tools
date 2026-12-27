"""Tests for Firewall v3300 (FWV215A-FWV215D): Live CF DoH MX + Tanium/Claroty/Vectra FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_cf_doh_mx_dnssec_fw_auditor as FWV215A,
    fw_enterprise_tanium_jamf_kandji_mdm_fw_auditor as FWV215B,
    fw_enterprise_forescout_armis_claroty_nozomi_ot_nac_fw_auditor as FWV215C,
    fw_enterprise_vectra_darktrace_extrahop_ndr_fw_auditor as FWV215D,
)


def test_fwv215a_offline_clean_and_degraded():
    clean = FWV215A.audit_cf_doh_mx({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["mx_count"] == 2
    bad = FWV215A.audit_cf_doh_mx({"dns": {"Status": 3, "AD": False, "Answer": []}})
    assert bad["score"] == 0 and bad["grade"] == "F" and bad["finding_count"] == 3


def test_fwv215a_live_cf_doh_mx():
    res = FWV215A.audit_cf_doh_mx({"domain": "cloudflare.com", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["mx_count"] >= 2
    assert res["score"] == 100


def test_fwv215b_mdm_relay_posture():
    assert FWV215B.audit_posture({})["score"] == 100
    bad = FWV215B.audit_posture({
        "zone_server_dmz_isolated": False,
        "apns_mdm_egress_scoped": False,
        "linear_chain_peer_restricted": False,
        "admin_console_oob_mfa": False,
        "package_repo_tls_verified": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv215c_ot_nac_posture():
    assert FWV215C.audit_posture({})["score"] == 100
    bad = FWV215C.audit_posture({
        "passive_span_interface_no_ip": False,
        "collector_to_cmc_tls_pinned": False,
        "active_query_disabled_in_l1": False,
        "nac_coa_radius_restricted": False,
        "ot_cloud_sync_proxy_gated": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv215d_ndr_sensor_posture():
    assert FWV215D.audit_posture({})["score"] == 100
    bad = FWV215D.audit_posture({
        "sensor_capture_mgmt_separated": False,
        "brain_sensor_mtls_enforced": False,
        "autonomous_response_scoped": False,
        "tls_session_key_feed_isolated": False,
        "siem_syslog_tls_only": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3300_markdown_reports():
    for mod in (FWV215A, FWV215B, FWV215C, FWV215D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_cf_doh_mx_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
