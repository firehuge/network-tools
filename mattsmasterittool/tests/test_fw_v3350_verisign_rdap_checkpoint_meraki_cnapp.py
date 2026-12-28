"""Tests for Firewall v3350 (FWV220A-FWV220D): Live Verisign RDAP .com + Check Point/Meraki/CNAPP FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_verisign_rdap_com_lock_fw_auditor as FWV220A,
    fw_enterprise_checkpoint_sonicwall_watchguard_ngfw_fw_auditor as FWV220B,
    fw_enterprise_meraki_aruba_central_juniper_mist_fw_auditor as FWV220C,
    fw_enterprise_prisma_cloud_wiz_orca_cnapp_fw_auditor as FWV220D,
)


def test_fwv220a_offline_clean_and_unlocked():
    clean = FWV220A.audit_verisign_rdap_com({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["registry_locked"] is True
    bad = FWV220A.audit_verisign_rdap_com({"rdap": {"ldhName": "EXAMPLE.COM", "status": ["active"], "secureDNS": {"delegationSigned": False}, "nameservers": []}})
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv220a_live_verisign_rdap_com():
    res = FWV220A.audit_verisign_rdap_com({"domain": "cloudflare.com", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["transfer_locked"] is True and res["registry_locked"] is True
    assert res["delegation_signed"] is True and res["ns_count"] >= 2
    assert res["score"] == 100


def test_fwv220b_ngfw_posture():
    assert FWV220B.audit_posture({})["score"] == 100
    bad = FWV220B.audit_posture({
        "wan_mgmt_https_ssh_disabled": False,
        "sic_or_central_mgmt_tls_pinned": False,
        "ips_antibot_prevent_mode": False,
        "ssl_vpn_mfa_and_cve_patched": False,
        "implicit_cleanup_drop_logged": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv220c_sdbranch_posture():
    assert FWV220C.audit_posture({})["score"] == 100
    bad = FWV220C.audit_posture({
        "guest_corp_vlan_l3_isolated": False,
        "cloud_dashboard_sso_mfa_ip_acl": False,
        "autovpn_ipsec_ikev2_aes256": False,
        "local_status_page_disabled": False,
        "rogue_ap_and_dot1x_enforced": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv220d_cnapp_posture():
    assert FWV220D.audit_posture({})["score"] == 100
    bad = FWV220D.audit_posture({
        "defender_console_mtls_scoped": False,
        "outpost_scanner_vpc_isolated": False,
        "saas_egress_fqdn_pinned": False,
        "admission_webhook_fail_policy_set": False,
        "cross_account_iam_external_id": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3350_markdown_reports():
    for mod in (FWV220A, FWV220B, FWV220C, FWV220D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_verisign_rdap_com_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
