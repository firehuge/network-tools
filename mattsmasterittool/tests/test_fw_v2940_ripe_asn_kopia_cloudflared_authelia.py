"""Verification tests for Firewall v2940 (FWV179A-FWV179D)."""
from __future__ import annotations

import asyncio
import pytest

from app.p4 import (
    fw_enterprise_authelia9091_authentik9000_zitadel_kratos_idp_fw_auditor as mod_d,
    fw_enterprise_cloudflared_ngrok_bore_frps7000_revtunnel_fw_auditor as mod_c,
    fw_enterprise_kopia_restic_borg_pbs8007_backup_vault_fw_auditor as mod_b,
    fw_enterprise_ripe_asn_neighbours_transit_leak_auditor as mod_a,
)


def test_fwv179a_ripe_asn_neighbours_pass_and_fail() -> None:
    ok = mod_a.audit_ripe_asn_neighbours({
        "asn": "AS64512",
        "approved_upstreams": [64513, 64514],
        "stub_as": True,
        "min_upstreams": 2,
        "live": False,
        "snapshot": {
            "neighbour_counts": {"left": 2, "right": 0, "uncertain": 0},
            "neighbours": [
                {"asn": 64513, "type": "left"},
                {"asn": 64514, "type": "left"},
            ],
        },
    })
    assert ok["status"] == "pass"
    assert ok["findings"] == []

    bad = mod_a.audit_ripe_asn_neighbours({
        "asn": "AS64512",
        "approved_upstreams": [64513],
        "stub_as": True,
        "min_upstreams": 2,
        "live": False,
        "snapshot": {
            "neighbour_counts": {"left": 1, "right": 2, "uncertain": 1},
            "neighbours": [
                {"asn": 64599, "type": "left"},
                {"asn": 64520, "type": "right"},
            ],
        },
    })
    assert bad["status"] == "fail"
    ids = {f["id"] for f in bad["findings"]}
    assert {"ASNN-01", "ASNN-02", "ASNN-03", "ASNN-04"}.issubset(ids)


@pytest.mark.parametrize(
    "mod,bad_line,good_line,expected_id",
    [
        (
            mod_b,
            "set rulebase security rules allow-pbs-wan from untrust to backup-vault service tcp-8007 action allow log-end no",
            "set rulebase security rules allow-pbs-oob from oob-mgmt to backup-vault service tcp-8007-tls action allow log-end yes",
            "BKVT-01",
        ),
        (
            mod_c,
            "set rulebase security rules allow-ngrok from server-zone to untrust application ngrok action allow log-end no",
            "set rulebase security rules allow-cf-dmz from cloudflared-dmz to app-web service tcp-443 action allow log-end yes",
            "RTUN-01",
        ),
        (
            mod_d,
            "set rulebase security rules allow-kratos-wan from untrust to idp-tier service tcp-4434 action allow log-end no",
            "set rulebase security rules allow-idp-waf from waf-edge to idp-tier service tcp-443 action allow log-end yes",
            "IDPX-01",
        ),
    ],
)
def test_fwv179_policy_auditors(mod, bad_line: str, good_line: str, expected_id: str) -> None:
    bad = mod.audit_policy({"device": "edge-fw-01", "config_text": bad_line})
    assert bad["status"] == "fail"
    assert expected_id in {f["id"] for f in bad["findings"]}

    good = mod.audit_policy({"device": "edge-fw-01", "config_text": good_line})
    assert good["status"] == "pass"
    assert good["score"] == 100


def test_fwv179_html_and_markdown_routes() -> None:
    async def _run() -> None:
        for mod in (mod_a, mod_b, mod_c, mod_d):
            if mod is mod_a:
                html_resp = await mod.ripe_asn_neighbours_page(None)  # type: ignore[arg-type]
                md_resp = await mod.ripe_asn_neighbours_md()
            else:
                html_resp = await mod.page(None)  # type: ignore[arg-type]
                md_resp = await mod.export_md()
            assert html_resp.status_code == 200
            assert 'scope="col"' in html_resp.body.decode("utf-8")
            assert md_resp.status_code == 200
            assert "#" in md_resp.body.decode("utf-8")

    asyncio.run(_run())
