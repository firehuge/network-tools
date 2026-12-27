"""Verification tests for Firewall v2970 (FWV182A-FWV182D)."""
from __future__ import annotations

import asyncio
import pytest

from app.p4 import (
    fw_enterprise_arin_rdap_ip_allocation_ownership_auditor as mod_a,
    fw_enterprise_kamailio_opensips_freeswitch_asterisk_sip_sbc_fw_auditor as mod_b,
    fw_enterprise_librenms_observium_cacti_prtg_snmp_poller_fw_auditor as mod_d,
    fw_enterprise_velociraptor8000_osquery_fleet_limacharlie_dfir_fw_auditor as mod_c,
)


def test_fwv182a_arin_rdap_ip_pass_and_fail() -> None:
    ok = mod_a.audit_arin_rdap_ip_ownership({
        "ip": "192.0.2.10",
        "expected_net_name": "EXAMPLE-NET",
        "expected_origin_asn": 64512,
        "live": False,
        "snapshot": {
            "handle": "NET-192-0-2-0-1",
            "name": "EXAMPLE-NET",
            "status": ["active"],
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
            "arin_originas0_originautnums": [64512],
        },
    })
    assert ok["status"] == "pass"
    assert ok["findings"] == []

    bad = mod_a.audit_arin_rdap_ip_ownership({
        "ip": "198.51.100.5",
        "expected_net_name": "EXPECTED-CORP",
        "expected_origin_asn": 64512,
        "live": False,
        "snapshot": {
            "handle": "NET-198-51-100-0-1",
            "name": "OTHER-ORG",
            "status": ["inactive"],
            "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 24}],
            "arin_originas0_originautnums": [64599],
        },
    })
    assert bad["status"] == "fail"
    ids = {f["id"] for f in bad["findings"]}
    assert {"RDAP-02", "RDAP-03", "RDAP-04"}.issubset(ids)


@pytest.mark.parametrize(
    "mod,bad_line,good_line,expected_id",
    [
        (
            mod_b,
            "set rulebase security rules allow-sip-wan from untrust to voip-tier service udp-5060 action allow log-end no",
            "set rulebase security rules allow-sip-carrier from sip-carrier-32 to sbc-dmz service tcp-5061 action allow log-end yes",
            "VOIP-01",
        ),
        (
            mod_c,
            "set rulebase security rules allow-velo-gui from untrust to dfir-tier service tcp-8889 action allow log-end no",
            "set rulebase security rules allow-velo-oob from ir-oob-vpn to dfir-tier service tcp-8889 action allow log-end yes",
            "DFIR-01",
        ),
        (
            mod_d,
            "set rulebase security rules allow-snmp-wan from untrust to oob-mgmt service udp-161 action allow log-end no",
            "set rulebase security rules allow-snmpv3 from librenms-32 to oob-mgmt service udp-161-v3 action allow log-end yes",
            "SNMP-01",
        ),
    ],
)
def test_fwv182_policy_auditors(mod, bad_line: str, good_line: str, expected_id: str) -> None:
    bad = mod.audit_policy({"device": "edge-fw-01", "config_text": bad_line})
    assert bad["status"] == "fail"
    assert expected_id in {f["id"] for f in bad["findings"]}

    good = mod.audit_policy({"device": "edge-fw-01", "config_text": good_line})
    assert good["status"] == "pass"
    assert good["score"] == 100


def test_fwv182_html_and_markdown_routes() -> None:
    async def _run() -> None:
        for mod in (mod_a, mod_b, mod_c, mod_d):
            if mod is mod_a:
                html_resp = await mod.arin_rdap_ip_page(None)  # type: ignore[arg-type]
                md_resp = await mod.arin_rdap_ip_md()
            else:
                html_resp = await mod.page(None)  # type: ignore[arg-type]
                md_resp = await mod.export_md()
            assert html_resp.status_code == 200
            assert 'scope="col"' in html_resp.body.decode("utf-8")
            assert md_resp.status_code == 200
            assert "#" in md_resp.body.decode("utf-8")

    asyncio.run(_run())
