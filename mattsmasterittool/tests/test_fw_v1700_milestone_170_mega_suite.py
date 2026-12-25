"""Tests for Ed25519-Signed Milestone v17.0.0 Firewall Mega-Suite (FWV70A-FWV70D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_cilium_ebpf_tetragon_l7_cni_k8s_networkpolicy_auditor as FWV70A,
    fw_enterprise_service_mesh_istio_linkerd_spiffe_mtls_strict_auditor as FWV70B,
    fw_enterprise_cloud_waf_bot_mgmt_api_schema_graphql_rate_limit_auditor as FWV70C,
    fw_enterprise_out_of_band_oob_console_bmc_idrac_ilo_airgap_mgmt_auditor as FWV70D,
)

CASES = [
    (FWV70A, "/api/v1/network/k8s-cilium-ebpf-networkpolicy-sec/audit", "/network/k8s-cilium-ebpf-networkpolicy-sec/report.md"),
    (FWV70B, "/api/v1/network/service-mesh-istio-spiffe-mtls-sec/audit", "/network/service-mesh-istio-spiffe-mtls-sec/report.md"),
    (FWV70C, "/api/v1/network/waap-api-schema-graphql-bot-sec/audit", "/network/waap-api-schema-graphql-bot-sec/report.md"),
    (FWV70D, "/api/v1/network/oob-console-bmc-idrac-ilo-sec/audit", "/network/oob-console-bmc-idrac-ilo-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1700_fw_milestone_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-k8s.example.net",
        "mgmt_ip": "192.0.2.100",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-k8s.example.net",
        "mgmt_ip": "192.0.2.101",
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
