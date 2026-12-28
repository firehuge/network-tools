"""Tests for Firewall v3330 (FWV218A-FWV218D): Live CF DoH NS + Aviatrix/ONTAP/BMC FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_cf_doh_ns_delegation_fw_auditor as FWV218A,
    fw_enterprise_aviatrix_alkira_prosimo_transit_fw_auditor as FWV218B,
    fw_enterprise_netapp_ontap_pure_powerstore_san_fw_auditor as FWV218C,
    fw_enterprise_hpe_ilo_dell_idrac_supermicro_bmc_fw_auditor as FWV218D,
)


def test_fwv218a_offline_clean_and_degraded():
    clean = FWV218A.audit_cf_doh_ns({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["ns_count"] == 2
    bad = FWV218A.audit_cf_doh_ns({"dns": {"Status": 0, "AD": False, "Answer": [{"type": 2, "data": "198.51.100.1"}]}})
    assert bad["score"] == 25 and bad["finding_count"] == 3


def test_fwv218a_live_cf_doh_ns():
    res = FWV218A.audit_cf_doh_ns({"domain": "cloudflare.com", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["ns_count"] >= 2
    assert res["score"] == 100


def test_fwv218b_transit_posture():
    assert FWV218B.audit_posture({})["score"] == 100
    bad = FWV218B.audit_posture({
        "transit_firenet_inspection_enabled": False,
        "network_domains_segmented": False,
        "high_perf_ipsec_aes256_gcm": False,
        "controller_mgmt_ip_restricted": False,
        "egress_fqdn_filter_enforced": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv218c_san_nas_posture():
    assert FWV218C.audit_posture({})["score"] == 100
    bad = FWV218C.audit_posture({
        "storage_mgmt_oob_isolated": False,
        "snapmirror_replication_encrypted": False,
        "smb_nfs_legacy_v1_disabled": False,
        "iscsi_vlan_isolated_chap": False,
        "immutable_snapshot_lock_enabled": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv218d_bmc_oob_posture():
    assert FWV218D.audit_posture({})["score"] == 100
    bad = FWV218D.audit_posture({
        "bmc_dedicated_oob_vrf": False,
        "ipmi_udp623_blocked_redfish_only": False,
        "virtual_media_kvm_restricted": False,
        "bmc_pki_cert_and_ad_mfa": False,
        "bmc_egress_internet_blocked": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3330_markdown_reports():
    for mod in (FWV218A, FWV218B, FWV218C, FWV218D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_cf_doh_ns_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
