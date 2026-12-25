"""Tests for v16.7.0 Firewall & Network Suite (FWV68A-FWV68D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_dnssec_ksk_zsk_rollover_nsec3_dane_tlsa_auditor as FWV68A,
    fw_enterprise_bgp_rpki_rov_aspa_irr_route_leak_prevention_auditor as FWV68B,
    fw_enterprise_evpn_vxlan_vtep_mac_mobility_bum_storm_guard_auditor as FWV68C,
    fw_enterprise_sdwan_sase_ipsec_post_quantum_ikev2_ppk_rfc8784_auditor as FWV68D,
)

CASES = [
    (FWV68A, "/api/v1/network/dnssec-ksk-zsk-nsec3-dane-sec/audit", "/network/dnssec-ksk-zsk-nsec3-dane-sec/report.md"),
    (FWV68B, "/api/v1/network/bgp-rpki-rov-aspa-rfc9234-sec/audit", "/network/bgp-rpki-rov-aspa-rfc9234-sec/report.md"),
    (FWV68C, "/api/v1/network/evpn-vxlan-vtep-mac-mobility-sec/audit", "/network/evpn-vxlan-vtep-mac-mobility-sec/report.md"),
    (FWV68D, "/api/v1/network/ipsec-pqc-ikev2-ppk-rfc8784-sec/audit", "/network/ipsec-pqc-ikev2-ppk-rfc8784-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1670_fw_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-core.example.net",
        "mgmt_ip": "192.0.2.80",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-core.example.net",
        "mgmt_ip": "192.0.2.81",
        "controls": {c[0]: False for c in mod.CHECKS},
    })
    assert all_fail["score"] == 0
    assert all_fail["grade"] == "F"
    assert all_fail["failed_checks"] == len(mod.CHECKS)

    md = mod.render_markdown(res)
    assert res["audit_title"] in md
    assert "| Control | Severity | Status | Remediation |" in md

    paths = {r.path for r in mod.router.routes}
    assert api_path in paths
    assert md_path in paths
