"""Verification tests for Firewall v2960 (FWV181A-FWV181D)."""
from __future__ import annotations

import asyncio
import pytest

from app.p4 import (
    fw_enterprise_alfresco8080_mayan_documenso_stirling_dms_fw_auditor as mod_b,
    fw_enterprise_odoo8069_erpnext_dolibarr_suitecrm_erp_fw_auditor as mod_c,
    fw_enterprise_pihole_adguard3000_technitium5380_blocky_dnsflt_fw_auditor as mod_d,
    fw_enterprise_ripe_bgp_update_activity_flap_auditor as mod_a,
)


def test_fwv181a_ripe_bgp_flap_pass_and_fail() -> None:
    ok = mod_a.audit_ripe_bgp_update_activity({
        "resource": "192.0.2.0/24",
        "max_peak_churn": 250,
        "max_total_withdrawals": 150,
        "live": False,
        "snapshot": {
            "updates": [
                {"announcements": 10, "withdrawals": 1},
                {"announcements": 12, "withdrawals": 2},
            ]
        },
    })
    assert ok["status"] == "pass"
    assert ok["findings"] == []

    bad = mod_a.audit_ripe_bgp_update_activity({
        "resource": "198.51.100.0/24",
        "max_peak_churn": 100,
        "max_total_withdrawals": 50,
        "live": False,
        "snapshot": {
            "updates": [
                {"announcements": 20, "withdrawals": 140},
            ]
        },
    })
    assert bad["status"] == "fail"
    ids = {f["id"] for f in bad["findings"]}
    assert {"FLAP-02", "FLAP-03", "FLAP-04"}.issubset(ids)


@pytest.mark.parametrize(
    "mod,bad_line,good_line,expected_id",
    [
        (
            mod_b,
            "set rulebase security rules allow-alfresco-wan from untrust to dms-tier service tcp-8080 action allow log-end no",
            "set rulebase security rules allow-dms-waf from waf-edge to dms-tier service tcp-443 action allow log-end yes",
            "DMSF-01",
        ),
        (
            mod_c,
            "set rulebase security rules allow-odoo-wan from untrust to erp-tier service tcp-8069 action allow log-end no",
            "set rulebase security rules allow-erp-waf from waf-edge to erp-tier service tcp-443 action allow log-end yes",
            "ERPF-01",
        ),
        (
            mod_d,
            "set rulebase security rules allow-dns-wan from untrust to dns-filter service udp-53 action allow log-end no",
            "set rulebase security rules allow-dns-lan from user-vlan to dns-filter service udp-53 action allow log-end yes",
            "DNSF-01",
        ),
    ],
)
def test_fwv181_policy_auditors(mod, bad_line: str, good_line: str, expected_id: str) -> None:
    bad = mod.audit_policy({"device": "edge-fw-01", "config_text": bad_line})
    assert bad["status"] == "fail"
    assert expected_id in {f["id"] for f in bad["findings"]}

    good = mod.audit_policy({"device": "edge-fw-01", "config_text": good_line})
    assert good["status"] == "pass"
    assert good["score"] == 100


def test_fwv181_html_and_markdown_routes() -> None:
    async def _run() -> None:
        for mod in (mod_a, mod_b, mod_c, mod_d):
            if mod is mod_a:
                html_resp = await mod.ripe_bgp_flap_page(None)  # type: ignore[arg-type]
                md_resp = await mod.ripe_bgp_flap_md()
            else:
                html_resp = await mod.page(None)  # type: ignore[arg-type]
                md_resp = await mod.export_md()
            assert html_resp.status_code == 200
            assert 'scope="col"' in html_resp.body.decode("utf-8")
            assert md_resp.status_code == 200
            assert "#" in md_resp.body.decode("utf-8")

    asyncio.run(_run())
