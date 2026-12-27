"""Tests for Firewall v3210 (FWV206A-FWV206D): Live CF DoH DMARC + OpenNebula/Shibboleth/TrueNAS FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_cloudflare_doh_dmarc_policy_fw_auditor as m_dmarc,
    fw_enterprise_opennebula_cloudstack_ovirt_kvm_hypervisor_fw_auditor as m_kvm,
    fw_enterprise_shibboleth_simplesamlphp_apereo_cas_federation_fw_auditor as m_saml,
    fw_enterprise_truenas_openmediavault_unraid_nas_iscsi_fw_auditor as m_nas,
)


def test_cloudflare_doh_dmarc_live_endpoint_verified():
    rec = m_dmarc.fetch_cloudflare_doh_dmarc("cloudflare.com")
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["dmarc_policy"] == "reject"
    assert rec["has_rua"] is True
    res = m_dmarc.evaluate_dmarc_policy_posture(rec)
    assert res["schema"] == "mmit.fw.cloudflare_doh_dmarc_policy.v1"
    assert res["posture_grade"] == "pass"


def test_cloudflare_doh_dmarc_offline_fail_scoring():
    bad = {
        "ok": True,
        "domain_name": "example.org",
        "dmarc_policy": "",
        "subdomain_policy": "",
        "pct_applied": 0,
        "has_rua": False,
        "dnssec_ad": False,
    }
    res = m_dmarc.evaluate_dmarc_policy_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "dmarc_record_missing" in codes


def test_opennebula_kvm_auditor_pass_and_fail():
    ok = m_kvm.evaluate_posture({k: True for k, *_ in m_kvm.CHECKS}, deployment_name="kvm-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_kvm.evaluate_posture({}, deployment_name="kvm-open-example")
    assert bad["posture_grade"] == "fail"


def test_shibboleth_saml_auditor_pass_and_fail():
    ok = m_saml.evaluate_posture({k: True for k, *_ in m_saml.CHECKS}, deployment_name="idp-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_saml.evaluate_posture({}, deployment_name="idp-open-example")
    assert bad["posture_grade"] == "fail"


def test_truenas_nas_auditor_pass_and_fail():
    ok = m_nas.evaluate_posture({k: True for k, *_ in m_nas.CHECKS}, deployment_name="nas-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_nas.evaluate_posture({}, deployment_name="nas-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_dmarc, m_kvm, m_saml, m_nas):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_cf_doh_dmarc_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
