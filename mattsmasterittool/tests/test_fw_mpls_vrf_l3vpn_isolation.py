"""Unit tests for MPLS L3VPN & VRF-Lite Isolation Security Auditor."""
import pytest
from app.p4 import fw_mpls_vrf_l3vpn_isolation as MPLS


def test_mpls_vrf_hardened_and_weak():
    hardened = (
        "vrf definition Mgmt-intf\n"
        "vrf definition TENANT-A\n"
        " route-target export 65001:100\n"
        " route-target import 65001:100\n"
        " maximum routes 5000 80\n"
        "no mpls ip propagate-ttl\n"
        "mpls ldp neighbor 198.51.100.1 password EXAMPLE_KC_REF\n"
        "mpls ldp logging neighbor-changes\n"
    )
    res = MPLS.audit_mpls_vrf_l3vpn_isolation(hardened)
    assert res["vendor"] == "cisco_iosxe_xr"
    assert res["mpls_vrf_score"] == 100
    assert res["mpls_vrf_grade"] == "A"
    assert res["stig_mpls_ready"] is True
    md = MPLS.render_mpls_vrf_l3vpn_markdown(res)
    assert "MPLS L3VPN & VRF-Lite Isolation Security Audit" in md

    weak = "vrf definition OPEN-LEAK\n route-target import *\n"
    bad = MPLS.audit_mpls_vrf_l3vpn_isolation(weak)
    assert bad["mpls_vrf_score"] < 40
    assert bad["stig_mpls_ready"] is False


def test_mpls_vrf_empty_raises():
    with pytest.raises(ValueError):
        MPLS.audit_mpls_vrf_l3vpn_isolation("")
