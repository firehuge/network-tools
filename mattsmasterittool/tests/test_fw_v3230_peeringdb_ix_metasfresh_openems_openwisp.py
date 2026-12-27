"""Tests for Firewall v3230 (FWV208A-FWV208D): Live PeeringDB IXP + Metasfresh/OpenEMS/OpenWISP FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_metasfresh_idempiere_ofbiz_erp_supplychain_fw_auditor as m_erp,
    fw_enterprise_openems_evcc_emhass_microgrid_der_ot_fw_auditor as m_der,
    fw_enterprise_openwisp_uisp_libreqos_wisp_controller_fw_auditor as m_wisp,
    fw_enterprise_peeringdb_ixp_exchange_posture_fw_auditor as m_ixp,
)


def test_peeringdb_ixp_live_endpoint_verified():
    rec = m_ixp.fetch_peeringdb_ixp(1)
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["found"] is True
    assert rec["net_count"] > 10
    assert rec["proto_ipv6"] is True
    res = m_ixp.evaluate_peeringdb_ixp_posture(rec)
    assert res["schema"] == "mmit.fw.peeringdb_ixp_exchange_posture.v1"
    assert res["posture_grade"] == "pass"


def test_peeringdb_ixp_offline_fail_scoring():
    bad = {
        "ok": True,
        "found": True,
        "ix_id": 99999,
        "ix_name": "Example Legacy IX",
        "country": "US",
        "net_count": 3,
        "fac_count": 1,
        "proto_ipv6": False,
    }
    res = m_ixp.evaluate_peeringdb_ixp_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "ixp_missing_ipv6_peering_lan" in codes
    assert "ixp_single_facility_spof" in codes


def test_metasfresh_erp_auditor_pass_and_fail():
    ok = m_erp.evaluate_posture({k: True for k, *_ in m_erp.CHECKS}, deployment_name="erp-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_erp.evaluate_posture({}, deployment_name="erp-open-example")
    assert bad["posture_grade"] == "fail"


def test_openems_microgrid_der_auditor_pass_and_fail():
    ok = m_der.evaluate_posture({k: True for k, *_ in m_der.CHECKS}, deployment_name="der-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_der.evaluate_posture({}, deployment_name="der-open-example")
    assert bad["posture_grade"] == "fail"


def test_openwisp_controller_auditor_pass_and_fail():
    ok = m_wisp.evaluate_posture({k: True for k, *_ in m_wisp.CHECKS}, deployment_name="wisp-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_wisp.evaluate_posture({}, deployment_name="wisp-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_ixp, m_erp, m_der, m_wisp):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_pdb_ixp_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
