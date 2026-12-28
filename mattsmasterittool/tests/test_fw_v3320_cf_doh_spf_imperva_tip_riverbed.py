"""Tests for Firewall v3320 (FWV217A-FWV217D): Live CF DoH SPF + Imperva/TIP/Riverbed FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_cf_doh_spf_hygiene_fw_auditor as FWV217A,
    fw_enterprise_imperva_akamai_kona_f5xc_waf_fw_auditor as FWV217B,
    fw_enterprise_recorded_future_anomali_threatconnect_tip_fw_auditor as FWV217C,
    fw_enterprise_riverbed_silverpeak_exinda_wanopt_fw_auditor as FWV217D,
)


def test_fwv217a_offline_clean_and_degraded():
    clean = FWV217A.audit_cf_doh_spf({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["all_qualifier"] == "-all"
    bad = FWV217A.audit_cf_doh_spf({"dns": {"Status": 0, "AD": False, "Answer": [
        {"type": 16, "data": '"v=spf1 ptr include:a.example.org include:b.example.org include:c.example.org include:d.example.org include:e.example.org include:f.example.org include:g.example.org include:h.example.org include:i.example.org include:j.example.org +all"'},
        {"type": 16, "data": '"v=spf1 -all"'},
    ]}})
    assert bad["score"] == 0 and bad["finding_count"] >= 4


def test_fwv217a_live_cf_doh_spf():
    res = FWV217A.audit_cf_doh_spf({"domain": "cloudflare.com", "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert res["dnssec_ad"] is True
    assert res["spf_count"] == 1
    assert res["all_qualifier"] in ("-all", "~all")
    assert res["dns_lookups"] <= 10
    assert res["score"] == 100


def test_fwv217b_cloud_waf_posture():
    assert FWV217B.audit_posture({})["score"] == 100
    bad = FWV217B.audit_posture({
        "origin_locked_to_waf_cidrs": False,
        "origin_mtls_or_secret_header": False,
        "waf_blocking_mode_enforced": False,
        "tls12_13_strict_cipher_policy": False,
        "waf_siem_log_stream_enabled": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv217c_tip_edl_posture():
    assert FWV217C.audit_posture({})["score"] == 100
    bad = FWV217C.audit_posture({
        "edl_https_cert_validated": False,
        "edl_auth_and_ip_restricted": False,
        "safelist_guardrail_enforced": False,
        "tip_cloud_egress_proxy_gated": False,
        "indicator_ttl_aging_enabled": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv217d_wanopt_posture():
    assert FWV217D.audit_posture({})["score"] == 100
    bad = FWV217D.audit_posture({
        "wanopt_mgmt_oob_isolated": False,
        "peering_tls_ipsec_encrypted": False,
        "ssl_peering_ca_hardened": False,
        "wccp_pbr_redirect_authenticated": False,
        "fail_to_wire_bypass_tested": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3320_markdown_reports():
    for mod in (FWV217A, FWV217B, FWV217C, FWV217D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_cf_doh_spf_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
