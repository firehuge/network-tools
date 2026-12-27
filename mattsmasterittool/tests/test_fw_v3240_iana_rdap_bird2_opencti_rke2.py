"""Tests for Firewall v3240 (FWV209A-FWV209D): Live IANA RDAP IPv4 + OpenBGPD/OpenCTI/RKE2 FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_iana_rdap_ipv4_bootstrap_rir_fw_auditor as m_iana,
    fw_enterprise_k3s_rke2_microk8s_k0s_edge_kubernetes_fw_auditor as m_k8s,
    fw_enterprise_openbgpd_bird2_gobgp_exabgp_route_daemon_fw_auditor as m_bgp,
    fw_enterprise_opencti_misp_thehive_threat_intel_soc_fw_auditor as m_soc,
)


def test_iana_rdap_ipv4_bootstrap_live_endpoint_verified():
    rec = m_iana.fetch_iana_rdap_ipv4_bootstrap(1)
    assert rec["ok"] is True
    assert rec["status_code"] == 200
    assert rec["service_count"] >= 5
    assert rec["rir_rdap_url"].startswith("https://")
    res = m_iana.evaluate_iana_rdap_bootstrap_posture(rec)
    assert res["schema"] == "mmit.fw.iana_rdap_ipv4_bootstrap.v1"
    assert res["posture_grade"] == "pass"


def test_iana_rdap_ipv4_bootstrap_offline_fail_scoring():
    bad = {
        "ok": True,
        "first_octet": 240,
        "service_count": 2,
        "publication": "",
        "rir_rdap_url": "",
        "https_only": False,
    }
    res = m_iana.evaluate_iana_rdap_bootstrap_posture(bad)
    assert res["posture_grade"] == "fail"
    codes = {f["code"] for f in res["findings"]}
    assert "incomplete_rir_bootstrap_table" in codes
    assert "ipv4_block_unassigned_in_rdap" in codes


def test_openbgpd_bird2_auditor_pass_and_fail():
    ok = m_bgp.evaluate_posture({k: True for k, *_ in m_bgp.CHECKS}, deployment_name="bgp-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_bgp.evaluate_posture({}, deployment_name="bgp-open-example")
    assert bad["posture_grade"] == "fail"


def test_opencti_misp_soc_auditor_pass_and_fail():
    ok = m_soc.evaluate_posture({k: True for k, *_ in m_soc.CHECKS}, deployment_name="soc-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_soc.evaluate_posture({}, deployment_name="soc-open-example")
    assert bad["posture_grade"] == "fail"


def test_k3s_rke2_edge_k8s_auditor_pass_and_fail():
    ok = m_k8s.evaluate_posture({k: True for k, *_ in m_k8s.CHECKS}, deployment_name="rke2-prod-example")
    assert ok["posture_grade"] == "pass"
    bad = m_k8s.evaluate_posture({}, deployment_name="rke2-open-example")
    assert bad["posture_grade"] == "fail"


def test_markdown_reports_return_200():
    for mod in (m_iana, m_bgp, m_soc, m_k8s):
        fn = getattr(mod, "md_report", None) or getattr(mod, "md_iana_rdap_report")
        resp = asyncio.run(fn())
        assert resp.status_code == 200
        assert "#" in resp.body.decode("utf-8")
