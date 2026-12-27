"""Tests for Firewall v3250 (FWV210A-FWV210D): Live IANA RDAP ASN + OpenFGA/OpenMetadata/Akeneo FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_akeneo_pimcore_ergonode_pim_dam_fw_auditor as m_pim,
    fw_enterprise_iana_rdap_asn_bootstrap_rir_fw_auditor as m_asn,
    fw_enterprise_openfga_cerbos_spicedb_authz_pdp_fw_auditor as m_fga,
    fw_enterprise_openmetadata_datahub_amundsen_catalog_fw_auditor as m_cat,
)


def test_iana_rdap_asn_bootstrap_live_endpoint_verified():
    rec = m_asn.fetch_iana_rdap_asn_bootstrap(13335)
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["service_count"] >= 5
    assert rec["rir_rdap_url"].startswith("https://")
    res = m_asn.evaluate_iana_rdap_asn_posture(rec)
    assert res["schema"] == "mmit.fw.iana_rdap_asn_bootstrap.v1"
    assert res["posture_grade"] == "pass"


def test_iana_rdap_asn_bootstrap_offline_fail_scoring():
    bad = {
        "ok": True,
        "asn": 64500,
        "service_count": 2,
        "publication": "",
        "rir_rdap_url": "",
        "https_only": False,
    }
    res = m_asn.evaluate_iana_rdap_asn_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "incomplete_rir_asn_bootstrap_table" in codes
    assert "asn_unassigned_in_iana_rdap" in codes


def test_openfga_cerbos_auditor_pass_and_fail():
    ok = m_fga.evaluate_posture({k: True for k, *_ in m_fga.CHECKS}, deployment_name="pdp-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_fga.evaluate_posture({}, deployment_name="pdp-open-example")
    assert bad["posture_grade"] == "fail"


def test_openmetadata_catalog_auditor_pass_and_fail():
    ok = m_cat.evaluate_posture({k: True for k, *_ in m_cat.CHECKS}, deployment_name="cat-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_cat.evaluate_posture({}, deployment_name="cat-open-example")
    assert bad["posture_grade"] == "fail"


def test_akeneo_pim_auditor_pass_and_fail():
    ok = m_pim.evaluate_posture({k: True for k, *_ in m_pim.CHECKS}, deployment_name="pim-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_pim.evaluate_posture({}, deployment_name="pim-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_asn, m_fga, m_cat, m_pim):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_iana_rdap_asn_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
