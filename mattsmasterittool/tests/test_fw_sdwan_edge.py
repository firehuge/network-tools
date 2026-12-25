"""Unit tests for Multi-Vendor SD-WAN, SASE & Cloud-Edge Security Auditor."""
from app.p4 import fw_sdwan_edge as S


def test_sdwan_edge_hardened_and_cleartext():
    good = S.audit_sdwan_edge(
        "config system sdwan\n"
        " config health-check\n  edit hub-sla\n next\n"
        " config service\n  edit erp-steer\n next\n"
        "end\n"
        "config vpn ipsec phase2-interface\n set certificate hub-ca\nend\n"
        "config firewall policy\n set utm-status enable\n set ips-sensor strict\nend\n"
        "config router bgp\n set bfd enable\nend"
    )
    assert good["vendor"] == "fortigate" and good["sdwan_score"] == 100 and good["sase_edge_ready"] is True

    bad = S.audit_sdwan_edge("interface Tunnel0\n tunnel mode gre ip")
    assert bad["sase_edge_ready"] is False and bad["sdwan_score"] == 0
    md = S.render_sdwan_edge_markdown(bad)
    assert "SD-WAN / SASE Edge Security Audit" in md and "encrypted_overlay_tunnels" in md
