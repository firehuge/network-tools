"""Unit tests for Smart-Building BMS, PACS/CCTV & PoE Campus Network Isolation Auditor."""
import pytest
from app.p4 import fw_bms_pacs_poe_isolation as BMS


def test_bms_pacs_poe_hardened_and_weak():
    hardened = (
        "catalyst vrf facility vlan bms pacs cctv\n"
        "bacnet-sc tls-1.3\n"
        "dot1x macsec switchport port-security errdisable\n"
        "cctv-egress-deny block-p2p-cloud\n"
        "pacs-acl pacs-server-only mfa-bastion\n"
        "syslog siem link-flap-alert mac-change-trap\n"
    )
    res = BMS.audit_bms_pacs_poe_isolation(hardened)
    assert res["vendor"] == "cisco_catalyst_ise"
    assert res["bms_poe_score"] == 100
    assert res["bms_poe_grade"] == "A"
    assert res["facility_net_ready"] is True
    md = BMS.render_bms_pacs_poe_markdown(res)
    assert "Smart-Building BMS, PACS/CCTV & PoE Campus Network Isolation Audit" in md

    weak = "catalyst bms-corp-bridge flat-vlan allow\n"
    bad = BMS.audit_bms_pacs_poe_isolation(weak)
    assert bad["bms_poe_score"] < 40
    assert bad["facility_net_ready"] is False


def test_bms_pacs_poe_empty_raises():
    with pytest.raises(ValueError):
        BMS.audit_bms_pacs_poe_isolation("")
