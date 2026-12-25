"""Unit tests for WireGuard & Overlay Mesh VPN Security Auditor."""
import pytest
from app.p4 import fw_wireguard_mesh_vpn as WG


def test_wireguard_hardened_and_wildcard_configs():
    hardened = (
        "[Interface]\n"
        "Address = 198.51.100.10/32\n"
        "PostUp = nft add table inet wg_killswitch; default-deny\n"
        "# key-expiry 30d; oidc mfa-required; fips-boundary non-fips-isolated; siem flow-log\n"
        "[Peer]\n"
        "PresharedKey = EXAMPLE_BASE64_PLACEHOLDER_NOT_A_REAL_KEY\n"
        "AllowedIPs = 203.0.113.10/32\n"
    )
    res = WG.audit_wireguard_mesh_vpn(hardened)
    assert res["vendor"] == "wireguard_native"
    assert res["mesh_vpn_score"] == 100
    assert res["mesh_vpn_grade"] == "A"
    assert res["ztmm_mesh_ready"] is True
    md = WG.render_wireguard_mesh_vpn_markdown(res)
    assert "WireGuard & Overlay Mesh VPN Security Audit" in md
    assert "100 / 100 (A)" in md

    weak = (
        "[Interface]\n"
        "Address = 198.51.100.20/32\n"
        "[Peer]\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
    )
    bad = WG.audit_wireguard_mesh_vpn(weak)
    assert bad["mesh_vpn_score"] < 40
    assert bad["ztmm_mesh_ready"] is False
    assert len(bad["recommendations"]) >= 4


def test_wireguard_empty_raises():
    with pytest.raises(ValueError):
        WG.audit_wireguard_mesh_vpn("")
