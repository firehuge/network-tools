"""Tests for Firewall v3360 (FWV221A-FWV221D): Live PIR RDAP .org + NetScaler/Cortex/MFT FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_pir_rdap_org_lock_fw_auditor as FWV221A,
    fw_enterprise_netscaler_haproxy_traefik_proxy_fw_auditor as FWV221B,
    fw_enterprise_cortex_defender_sentinel_telemetry_fw_auditor as FWV221C,
    fw_enterprise_moveit_goanywhere_servu_mft_fw_auditor as FWV221D,
)


def test_fwv221a_offline_clean_and_unlocked():
    clean = FWV221A.audit_pir_rdap_org({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["transfer_locked"] is True
    bad = FWV221A.audit_pir_rdap_org({"rdap": {"ldhName": "example.org", "status": ["active"], "secureDNS": {"delegationSigned": False}, "nameservers": []}})
    assert bad["score"] == 0 and bad["finding_count"] == 4


def test_fwv221a_live_pir_rdap_org():
    res = FWV221A.audit_pir_rdap_org({"domain": "ietf.org", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["transfer_locked"] is True and res["delete_locked"] is True
    assert res["delegation_signed"] is True and res["ns_count"] >= 2
    assert res["score"] == 100


def test_fwv221b_proxy_posture():
    assert FWV221B.audit_posture({})["score"] == 100
    bad = FWV221B.audit_posture({
        "nsip_admin_api_oob_isolated": False,
        "http_request_smuggling_strict_parse": False,
        "upstream_tls_verify_enforced": False,
        "rate_limit_and_bot_acl_active": False,
        "cve_bleed_session_hardening_applied": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv221c_telemetry_posture():
    assert FWV221C.audit_posture({})["score"] == 100
    bad = FWV221C.audit_posture({
        "broker_vm_ama_proxy_centralized": False,
        "tls_inspect_bypass_fqdn_pinned": False,
        "dcr_ingest_private_link_or_tls13": False,
        "live_response_remote_shell_audited": False,
        "broker_mgmt_oob_restricted": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv221d_mft_posture():
    assert FWV221D.audit_posture({})["score"] == 100
    bad = FWV221D.audit_posture({
        "mft_admin_console_blocked_on_wan": False,
        "dmz_gateway_no_data_at_rest": False,
        "sftp_ftps_only_plaintext_ftp_blocked": False,
        "waf_sqli_virtual_patch_in_front": False,
        "icap_av_dlp_scan_enforced": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3360_markdown_reports():
    for mod in (FWV221A, FWV221B, FWV221C, FWV221D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_pir_rdap_org_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
