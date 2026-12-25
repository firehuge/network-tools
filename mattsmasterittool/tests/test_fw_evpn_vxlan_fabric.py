"""Unit tests for Data Center Spine-Leaf & EVPN-VXLAN Fabric Security Auditor."""
import pytest
from app.p4 import fw_evpn_vxlan_fabric as EVPN


def test_evpn_vxlan_hardened_and_unauth_leak():
    good = EVPN.audit_evpn_vxlan_fabric(
        "feature nv overlay\n"
        "nv overlay evpn\n"
        "vrf context TENANT-PROD\n"
        " vni 50001\n"
        " rd auto\n"
        " route-target both auto evpn\n"
        "interface nve1\n"
        " source-interface loopback1\n"
        " member vni 10010\n"
        "  suppress-arp\n"
        "router bgp 65100\n"
        " neighbor 198.51.100.1\n"
        "  password 3 ENC_BGP_KEY_EXAMPLE\n"
        "  bfd\n"
        "macsec policy DC-FAB cipher-suite gcm-aes-256\n"
        "copp profile strict\n"
        "telemetry gnmi\n"
    )
    assert good["vendor"] == "cisco_nxos"
    assert good["fabric_score"] == 100
    assert good["fabric_grade"] == "A"
    assert good["dc_fabric_ready"] is True

    bad = EVPN.audit_evpn_vxlan_fabric(
        "interface vxlan1\n"
        "import vrf all\n"
    )
    assert bad["vendor"] == "arista_eos"
    assert bad["dc_fabric_ready"] is False
    assert bad["fabric_score"] == 0
    assert bad["fabric_grade"] == "F"
    md = EVPN.render_evpn_vxlan_fabric_markdown(bad)
    assert "RFC 7432" in md
    assert "authenticated_bgp_evpn_peering" in md


def test_evpn_empty_raises():
    with pytest.raises(ValueError):
        EVPN.audit_evpn_vxlan_fabric("")
