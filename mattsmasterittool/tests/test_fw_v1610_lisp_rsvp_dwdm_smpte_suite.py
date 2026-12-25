"""Tests for v1610 Firewall & Network Suite (FWV63A-FWV63D): LISP, RSVP-TE, DWDM, SMPTE 2110."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_lisp_sd_access_rfc9300_map_server_control_plane_auditor as FWV63A,
    fw_enterprise_rsvp_te_mpls_rfc2747_tunnel_auth_frr_resilience_auditor as FWV63B,
    fw_enterprise_dwdm_400gzr_coherent_optical_otdr_fiber_tap_auditor as FWV63C,
    fw_enterprise_broadcast_smpte_st2110_media_ip_ptp_multicast_fw_auditor as FWV63D,
)


def test_fwv63a_lisp_sdaccess_audit_and_md():
    rep = FWV63A.audit_lisp_sdaccess_control_plane()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "LISP / Cisco SD-Access" in FWV63A.render_markdown(rep)


def test_fwv63b_rsvp_te_audit_and_md():
    rep = FWV63B.audit_rsvp_te_mpls_security()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "RSVP-TE / MPLS-TE" in FWV63B.render_markdown(rep)


def test_fwv63c_dwdm_optical_audit_and_md():
    rep = FWV63C.audit_dwdm_400gzr_optical()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "DWDM / 400G-ZR+" in FWV63C.render_markdown(rep)


def test_fwv63d_smpte_2110_audit_and_md():
    rep = FWV63D.audit_broadcast_smpte_st2110()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "SMPTE ST 2110" in FWV63D.render_markdown(rep)
