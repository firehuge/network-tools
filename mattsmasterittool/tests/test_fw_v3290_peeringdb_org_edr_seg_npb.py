"""Tests for Firewall v3290 (FWV214A-FWV214D): Live PeeringDB Org + EDR/SEG/NPB FW auditors."""
import asyncio
from app.p4 import (
    fw_enterprise_peeringdb_org_entity_fw_auditor as FWV214A,
    fw_enterprise_crowdstrike_sentinelone_carbonblack_edr_fw_auditor as FWV214B,
    fw_enterprise_proofpoint_mimecast_barracuda_seg_fw_auditor as FWV214C,
    fw_enterprise_gigamon_ixia_netscout_npb_tap_fw_auditor as FWV214D,
)


def test_fwv214a_offline_clean_and_degraded():
    clean = FWV214A.audit_peeringdb_org({})
    assert clean["score"] == 100 and clean["grade"] == "A" and clean["finding_count"] == 0
    bad = FWV214A.audit_peeringdb_org({"org": {"id": 9999, "name": "", "status": "deleted", "country": "", "city": "", "website": "http://example.org"}})
    assert bad["score"] == 0 and bad["grade"] == "F" and bad["finding_count"] == 5


def test_fwv214a_live_peeringdb_org():
    res = FWV214A.audit_peeringdb_org({"org_id": 4715, "live": True})
    assert res["source_mode"] == "live"
    assert res["http_status"] == 200
    assert "Cloudflare" in res["org_name"]
    assert res["status"] == "ok" and res["country"] == "US" and res["https_website"] is True
    assert res["score"] == 100


def test_fwv214b_edr_egress_posture():
    ok = FWV214B.audit_posture({})
    assert ok["score"] == 100 and ok["grade"] == "A"
    bad = FWV214B.audit_posture({
        "tls_pinned_bypass_scoped": False,
        "egress_port_443_only": False,
        "no_untrusted_inbound_mgmt": False,
        "proxy_mtls_or_auth_enforced": False,
        "soar_webhook_egress_restricted": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv214c_seg_smtp_posture():
    ok = FWV214C.audit_posture({})
    assert ok["score"] == 100 and ok["grade"] == "A"
    bad = FWV214C.audit_posture({
        "direct_smtp_bypass_blocked": False,
        "starttls_and_mta_sts_enforced": False,
        "dmarc_reject_enforced": False,
        "outbound_smarthost_locked": False,
        "seg_admin_ui_isolated": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fwv214d_npb_tap_posture():
    ok = FWV214D.audit_posture({})
    assert ok["score"] == 100 and ok["grade"] == "A"
    bad = FWV214D.audit_posture({
        "oob_mgmt_isolated": False,
        "tool_ports_unidirectional": False,
        "tls_decrypt_keystore_hardened": False,
        "snmpv3_authpriv_only": False,
        "inline_bypass_fail_policy_verified": False,
    })
    assert bad["score"] == 0 and bad["finding_count"] == 5


def test_fw_v3290_markdown_reports():
    for mod in (FWV214A, FWV214B, FWV214C, FWV214D):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_peeringdb_org_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert b"Score: 100/100" in resp.body
