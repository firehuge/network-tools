"""Tests for Firewall v3220 (FWV207A-FWV207D): Live PeeringDB Net ASN + Sympa/FUXA/Kanidm FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_fuxa_openscada_web_hmi_modbus_ot_fw_auditor as m_hmi,
    fw_enterprise_kanidm_lldap_glauth_lightweight_ldap_fw_auditor as m_ldap,
    fw_enterprise_peeringdb_network_asn_policy_fw_auditor as m_pdb,
    fw_enterprise_sympa_mailman3_openemm_sendy_mailing_list_fw_auditor as m_list,
)


def test_peeringdb_network_asn_live_endpoint_verified():
    rec = m_pdb.fetch_peeringdb_network_asn(13335)
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["found"] is True
    assert rec["asn"] == 13335
    assert rec["irr_as_set"] != ""
    res = m_pdb.evaluate_peeringdb_network_posture(rec)
    assert res["schema"] == "mmit.fw.peeringdb_network_asn_policy.v1"
    assert res["posture_grade"] == "pass"


def test_peeringdb_network_asn_offline_fail_scoring():
    bad = {
        "ok": True,
        "found": True,
        "asn": 64500,
        "network_name": "Example Unfiltered ASN",
        "irr_as_set": "",
        "policy_general": "",
        "info_prefixes4": 0,
        "info_ipv6": False,
    }
    res = m_pdb.evaluate_peeringdb_network_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "missing_irr_as_set" in codes
    assert "missing_ipv4_max_prefix_limit" in codes


def test_sympa_mailing_list_auditor_pass_and_fail():
    ok = m_list.evaluate_posture({k: True for k, *_ in m_list.CHECKS}, deployment_name="lists-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_list.evaluate_posture({}, deployment_name="lists-open-example")
    assert bad["posture_grade"] == "fail"


def test_fuxa_web_hmi_ot_auditor_pass_and_fail():
    ok = m_hmi.evaluate_posture({k: True for k, *_ in m_hmi.CHECKS}, deployment_name="hmi-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_hmi.evaluate_posture({}, deployment_name="hmi-open-example")
    assert bad["posture_grade"] == "fail"


def test_kanidm_ldap_auditor_pass_and_fail():
    ok = m_ldap.evaluate_posture({k: True for k, *_ in m_ldap.CHECKS}, deployment_name="dir-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_ldap.evaluate_posture({}, deployment_name="dir-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_pdb, m_list, m_hmi, m_ldap):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_pdb_net_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
