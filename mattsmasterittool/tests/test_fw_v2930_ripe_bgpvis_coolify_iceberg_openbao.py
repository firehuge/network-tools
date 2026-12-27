"""Verification tests for Firewall v2930 (FWV178A-FWV178D)."""
from __future__ import annotations

import asyncio

import pytest

from app.p4 import (
    fw_enterprise_coolify_caprover_dokploy_dokku_paas_fw_auditor as mod_b,
    fw_enterprise_iceberg_rest_nessie_lakefs_gravitino_catalog_fw_auditor as mod_c,
    fw_enterprise_openbao_infisical_akeyless_doppler_secrets_fw_auditor as mod_d,
    fw_enterprise_ripe_bgp_routing_status_visibility_leak_auditor as mod_a,
)


def test_fwv178a_ripe_bgp_routing_status_pass_and_fail() -> None:
    res_ok = mod_a.audit_ripe_bgp_routing_status({
        "prefix": "192.0.2.0/24",
        "expected_origin_asn": 64512,
        "live": False,
        "snapshot": {
            "visibility": {"v4": {"ris_peers_seeing": 320, "total_ris_peers": 324}},
            "origins": [{"origin": 64512, "route_objects": ["ARIN", "RADB"]}],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["visibility_pct"] > 95.0
    assert res_ok["findings"] == []

    res_bad = mod_a.audit_ripe_bgp_routing_status({
        "prefix": "198.51.100.0/24",
        "expected_origin_asn": 64512,
        "live": False,
        "snapshot": {
            "visibility": {"v4": {"ris_peers_seeing": 120, "total_ris_peers": 324}},
            "origins": [{"origin": 64513, "route_objects": []}],
        },
    })
    assert res_bad["status"] == "fail"
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"BGPV-02", "BGPV-03", "BGPV-05"}.issubset(ids)


@pytest.mark.parametrize(
    "mod,bad_line,good_line,expected_id",
    [
        (
            mod_b,
            "set rulebase security rules allow-coolify from untrust to paas-mgmt service tcp-8000 action allow log-end no",
            "set rulebase security rules allow-paas-oob from oob-mgmt to paas-mgmt service tcp-443 action allow log-end yes",
            "PAAS-01",
        ),
        (
            mod_c,
            "set rulebase security rules allow-iceberg-wan from untrust to lakehouse-catalog service tcp-8181 action allow log-end no",
            "set rulebase security rules allow-iceberg-tls from trino-compute to lakehouse-catalog service tcp-443 action allow log-end yes",
            "LHCAT-01",
        ),
        (
            mod_d,
            "set rulebase security rules allow-openbao-wan from untrust to secrets-tier service tcp-8200 action allow log-end no",
            "set rulebase security rules allow-openbao-mtls from app-workloads to secrets-tier service tcp-8200-mtls action allow log-end yes",
            "SECR-01",
        ),
    ],
)
def test_fwv178_policy_auditors(mod, bad_line: str, good_line: str, expected_id: str) -> None:
    bad = mod.audit_policy({"device": "edge-fw-01", "config_text": bad_line})
    assert bad["status"] == "fail"
    assert expected_id in {f["id"] for f in bad["findings"]}
    assert bad["score"] < 100

    good = mod.audit_policy({"device": "edge-fw-01", "config_text": good_line})
    assert good["status"] == "pass"
    assert good["score"] == 100
    assert good["findings"] == []


def test_fwv178_html_and_markdown_routes() -> None:
    async def _run() -> None:
        for mod in (mod_a, mod_b, mod_c, mod_d):
            if mod is mod_a:
                html_resp = await mod.ripe_bgp_routing_status_page(None)  # type: ignore[arg-type]
                md_resp = await mod.ripe_bgp_routing_status_md()
            else:
                html_resp = await mod.page(None)  # type: ignore[arg-type]
                md_resp = await mod.export_md()
            assert html_resp.status_code == 200
            assert 'scope="col"' in html_resp.body.decode("utf-8")
            assert md_resp.status_code == 200
            assert "#" in md_resp.body.decode("utf-8")

    asyncio.run(_run())
