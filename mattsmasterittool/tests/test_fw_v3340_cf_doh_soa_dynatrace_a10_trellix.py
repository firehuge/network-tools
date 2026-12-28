"""Tests for Firewall v3340 (FWV219A-FWV219D): Live CF DoH SOA + Dynatrace/A10/Trellix FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_cf_doh_soa_hygiene_fw_auditor as FWV219A,
    fw_enterprise_dynatrace_appdynamics_newrelic_apm_fw_auditor as FWV219B,
    fw_enterprise_kemp_loadmaster_a10_radware_adc_fw_auditor as FWV219C,
    fw_enterprise_trellix_sophos_eset_endpoint_fw_auditor as FWV219D,
)


def test_fwv219a_offline_clean_and_degraded():
    clean = FWV219A.audit_cf_doh_soa({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["serial"] == 2026122701
    bad = FWV219A.audit_cf_doh_soa({"dns": {"Status": 0, "AD": False, "Answer": [{"type": 6, "data": "ns1.example.org. hm.example.org. 1 3600 7200 3600 172800"}]}})
    assert bad["score"] == 30 and bad["finding_count"] == 4


def test_fwv219a_live_cf_doh_soa():
    res = FWV219A.audit_cf_doh_soa({"domain": "cloudflare.com", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["serial"] > 0 and res["expire"] >= 86400
    assert res["score"] == 100


def test_fwv219b_apm_posture():
    assert FWV219B.audit_posture({})["score"] == 100
    bad = FWV219B.audit_posture({
        "activegate_proxy_centralized": False,
        "egress_fqdn_pinned_tls13": False,
        "synthetic_probe_zone_isolated": False,
        "pii_data_masking_before_egress": False,
        "apm_api_token_rotation_scoped": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv219c_adc_posture():
    assert FWV219C.audit_posture({})["score"] == 100
    bad = FWV219C.audit_posture({
        "adc_mgmt_gui_ssh_oob_only": False,
        "backend_reencrypt_tls12_plus": False,
        "ha_vrrp_sync_authenticated": False,
        "legacy_tls_and_rc4_disabled": False,
        "waf_ddos_syn_cookie_enabled": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv219d_endpoint_mgmt_posture():
    assert FWV219D.audit_posture({})["score"] == 100
    bad = FWV219D.audit_posture({
        "agent_handler_dmz_segmented": False,
        "console_port_8443_oob_only": False,
        "agent_comms_tls_cert_pinned": False,
        "dat_signature_mirror_proxied": False,
        "syslog_siem_forward_tls": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3340_markdown_reports():
    for mod in (FWV219A, FWV219B, FWV219C, FWV219D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_cf_doh_soa_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
