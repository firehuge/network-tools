"""Tests for Firewall v3310 (FWV216A-FWV216D): Live CF DoH DS + XSOAR/SailPoint/HSM FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_cf_doh_ds_dnssec_fw_auditor as FWV216A,
    fw_enterprise_xsoar_splunk_soar_tines_swimlane_fw_auditor as FWV216B,
    fw_enterprise_sailpoint_saviynt_cyberark_iga_fw_auditor as FWV216C,
    fw_enterprise_thales_luna_entrust_nshield_utimaco_hsm_fw_auditor as FWV216D,
)


def test_fwv216a_offline_clean_and_weak_crypto():
    clean = FWV216A.audit_cf_doh_ds({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["algorithms"] == [13]
    weak = FWV216A.audit_cf_doh_ds({"dns": {"Status": 0, "AD": True, "Answer": [{"type": 43, "data": "1234 5 1 deadbeef"}]}})
    assert weak["score"] == 55 and weak["finding_count"] == 2
    bad = FWV216A.audit_cf_doh_ds({"dns": {"Status": 2, "AD": False, "Answer": []}})
    assert bad["score"] == 0 and bad["grade"] == "F"


def test_fwv216a_live_cf_doh_ds():
    res = FWV216A.audit_cf_doh_ds({"domain": "cloudflare.com", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["ds_count"] >= 1
    assert 13 in res["algorithms"] and 2 in res["digests"]
    assert res["score"] == 100


def test_fwv216b_soar_posture():
    assert FWV216B.audit_posture({})["score"] == 100
    bad = FWV216B.audit_posture({
        "engine_to_fw_api_scoped": False,
        "playbook_egress_allowlisted": False,
        "webhook_ingress_hmac_mtls": False,
        "secrets_vault_mtls_only": False,
        "dev_prod_soar_segmented": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv216c_iga_posture():
    assert FWV216C.audit_posture({})["score"] == 100
    bad = FWV216C.audit_posture({
        "va_outbound_443_only": False,
        "ad_ldaps_636_enforced": False,
        "jdbc_connector_tls_scoped": False,
        "iga_admin_sso_oob_only": False,
        "audit_log_siem_tls": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv216d_hsm_posture():
    assert FWV216D.audit_posture({})["score"] == 100
    bad = FWV216D.audit_posture({
        "hsm_vlan_strictly_isolated": False,
        "ntls_kmip_client_allowlisted": False,
        "hsm_ssh_ped_oob_only": False,
        "ha_sync_link_encrypted_isolated": False,
        "ntp_syslog_authenticated": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3310_markdown_reports():
    for mod in (FWV216A, FWV216B, FWV216C, FWV216D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_cf_doh_ds_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
