"""Verification tests for Firewall v2950 (FWV180A-FWV180D)."""
from __future__ import annotations

import asyncio
import pytest

from app.p4 import (
    fw_enterprise_gitea3000_forgejo_woodpecker_drone_gitci_fw_auditor as mod_c,
    fw_enterprise_nextcloud_ocis9200_seafile_syncthing22000_efss_fw_auditor as mod_d,
    fw_enterprise_ripe_prefix_bgp_irr_consistency_auditor as mod_a,
    fw_enterprise_rustdesk_meshcentral_tacticalrmm_guacd_rmm_fw_auditor as mod_b,
)


def test_fwv180a_ripe_prefix_bgp_irr_pass_and_fail() -> None:
    ok = mod_a.audit_ripe_prefix_bgp_irr_consistency({
        "prefix": "192.0.2.0/24",
        "expected_origin_asn": 64512,
        "live": False,
        "snapshot": {
            "routes": [
                {
                    "in_bgp": True,
                    "in_whois": True,
                    "irr_sources": ["ARIN", "RADB"],
                    "prefix": "192.0.2.0/24",
                    "origin": 64512,
                }
            ]
        },
    })
    assert ok["status"] == "pass"
    assert ok["findings"] == []

    bad = mod_a.audit_ripe_prefix_bgp_irr_consistency({
        "prefix": "198.51.100.0/24",
        "expected_origin_asn": 64512,
        "live": False,
        "snapshot": {
            "routes": [
                {"in_bgp": True, "in_whois": False, "irr_sources": [], "origin": 64599},
                {"in_bgp": False, "in_whois": True, "irr_sources": ["RADB"], "origin": 64512},
            ]
        },
    })
    assert bad["status"] == "fail"
    ids = {f["id"] for f in bad["findings"]}
    assert {"IRRC-02", "IRRC-03", "IRRC-04"}.issubset(ids)


@pytest.mark.parametrize(
    "mod,bad_line,good_line,expected_id",
    [
        (
            mod_b,
            "set rulebase security rules allow-guacd-wan from untrust to rmm-tier service tcp-4822 action allow log-end no",
            "set rulebase security rules allow-guacd-tls from guac-web to guacd-host service tcp-4822-tls action allow log-end yes",
            "RMMF-01",
        ),
        (
            mod_c,
            "set rulebase security rules allow-woodpecker-wan from untrust to git-tier service tcp-9000 action allow log-end no",
            "set rulebase security rules allow-git-waf from waf-edge to git-tier service tcp-443 action allow log-end yes",
            "GITC-01",
        ),
        (
            mod_d,
            "set rulebase security rules allow-syncthing from user-vlan to untrust service tcp-22000 action allow log-end no",
            "set rulebase security rules allow-efss-waf from waf-edge to efss-tier service tcp-443 action allow log-end yes",
            "EFSS-01",
        ),
    ],
)
def test_fwv180_policy_auditors(mod, bad_line: str, good_line: str, expected_id: str) -> None:
    bad = mod.audit_policy({"device": "edge-fw-01", "config_text": bad_line})
    assert bad["status"] == "fail"
    assert expected_id in {f["id"] for f in bad["findings"]}

    good = mod.audit_policy({"device": "edge-fw-01", "config_text": good_line})
    assert good["status"] == "pass"
    assert good["score"] == 100


def test_fwv180_html_and_markdown_routes() -> None:
    async def _run() -> None:
        for mod in (mod_a, mod_b, mod_c, mod_d):
            if mod is mod_a:
                html_resp = await mod.ripe_prefix_bgp_irr_page(None)  # type: ignore[arg-type]
                md_resp = await mod.ripe_prefix_bgp_irr_md()
            else:
                html_resp = await mod.page(None)  # type: ignore[arg-type]
                md_resp = await mod.export_md()
            assert html_resp.status_code == 200
            assert 'scope="col"' in html_resp.body.decode("utf-8")
            assert md_resp.status_code == 200
            assert "#" in md_resp.body.decode("utf-8")

    asyncio.run(_run())
