"""Unit tests for Cloud Direct Connect, ExpressRoute & MPLS WAN Peering Security Auditor."""
import pytest
from app.p4 import fw_wan_cloud_interconnect as WAN


def test_wan_cloud_interconnect_hardened_and_cleartext():
    good = WAN.audit_wan_cloud_interconnect(
        "! AWS Direct Connect edge router (dual-pop diverse-carrier)\n"
        "vrf definition PROD-CLOUD\n"
        "mka policy DX-MACSEC\n"
        " macsec cipher-suite gcm-aes-xpn-256\n"
        "router bgp 65100\n"
        " bgp log-neighbor-changes\n"
        " neighbor 198.51.100.1 password 7 REDACTED\n"
        " neighbor 198.51.100.1 fall-over bfd\n"
        " neighbor 198.51.100.1 maximum-prefix 500\n"
        " neighbor 198.51.100.1 prefix-list CLOUD-IN in\n"
        "logging host 203.0.113.50\n"
    )
    assert good["wan_interconnect_score"] == 100
    assert good["wan_interconnect_grade"] == "A"
    assert good["tic3_wan_ready"] is True

    bad = WAN.audit_wan_cloud_interconnect(
        "router bgp 65100\n neighbor 198.51.100.9 remote-as 65200\n"
    )
    assert bad["tic3_wan_ready"] is False
    assert bad["wan_interconnect_score"] == 0
    assert bad["wan_interconnect_grade"] == "F"
    md = WAN.render_wan_cloud_interconnect_markdown(bad)
    assert "NIST SC-7/SC-8" in md
    assert "wan_transit_macsec_or_ipsec_encrypted" in md


def test_wan_cloud_interconnect_empty_raises():
    with pytest.raises(ValueError):
        WAN.audit_wan_cloud_interconnect(" ")
