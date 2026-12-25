"""Unit tests for BGP RPKI ROV & MANRS Peering Security Auditor."""
import pytest
from app.p4 import fw_bgp_rpki_manrs as RPKI


def test_bgp_rpki_hardened_and_open():
    good = RPKI.audit_bgp_rpki_manrs(
        "router bgp 64512\n"
        " bgp log-neighbor-changes\n"
        " bgp rpki server tcp 198.51.100.10 port 3323 refresh 60\n"
        " neighbor 203.0.113.1 ttl-security hops 1\n"
        " neighbor 203.0.113.1 fall-over bfd\n"
        " neighbor 203.0.113.1 maximum-prefix 50000 80\n"
        " neighbor 203.0.113.1 prefix-list IRR-IN in\n"
        " neighbor 203.0.113.1 remove-private-as\n"
        " route-map RPKI-IN deny 10\n"
        "  match rpki invalid\n"
        "logging host 203.0.113.50 syslog siem\n"
    )
    assert good["vendor"] == "cisco_iosxe_xr"
    assert good["rpki_manrs_score"] == 100
    assert good["rpki_manrs_grade"] == "A"
    assert good["manrs_ready"] is True

    bad = RPKI.audit_bgp_rpki_manrs("router bgp 64512\n no bgp rpki\n")
    assert bad["manrs_ready"] is False
    assert bad["rpki_manrs_score"] == 0
    assert bad["rpki_manrs_grade"] == "F"
    md = RPKI.render_bgp_rpki_manrs_markdown(bad)
    assert "RFC 6811" in md
    assert "rpki_route_origin_validation_drop_invalid" in md


def test_bgp_rpki_empty_raises():
    with pytest.raises(ValueError):
        RPKI.audit_bgp_rpki_manrs(" ")
