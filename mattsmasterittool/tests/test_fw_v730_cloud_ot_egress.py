"""Unit tests for Multi-Cloud Transit, OT/ICS Purdue, and Egress DLP/C2 Auditors."""
from __future__ import annotations

from app.p4.fw_cloud_transit_peering_auditor import audit_cloud_transit_peering, render_cloud_transit_markdown
from app.p4.fw_egress_dlp_c2_beaconing_auditor import audit_egress_dlp_c2, render_egress_dlp_c2_markdown
from app.p4.fw_ot_ics_purdue_zone_auditor import audit_ot_purdue_conduits, render_ot_purdue_markdown


def test_cloud_transit_flags_nonprod_to_prod_bypass():
    res = audit_cloud_transit_peering([
        {"name": "dev-vpc-1", "cloud": "aws", "env": "dev", "routes_to_prod": True, "inspection_firewall_inline": False, "encrypted_in_transit": False, "default_route_egress_inspected": False, "flow_logs_enabled": False},
    ])
    assert res["transit_compliant"] is False
    assert res["uninspected_prod_paths"] == 1
    assert "dev-vpc-1" in render_cloud_transit_markdown(res)


def test_ot_purdue_flags_idmz_bypass_and_uninspected_modbus():
    res = audit_ot_purdue_conduits([
        {"id": "C-01", "src_level": 4, "dst_level": 1, "protocol": "modbus", "via_idmz": False, "uni_directional_or_dpi": False, "mfa_jump_host": False},
    ])
    assert res["iec62443_ready"] is False
    assert res["idmz_bypass_violations"] == 1
    assert res["uninspected_ics_protocols"] == 1
    assert "C-01" in render_ot_purdue_markdown(res)


def test_egress_dlp_c2_flags_open_outbound_and_smb_exfil():
    res = audit_egress_dlp_c2([
        {"zone": "corp-users", "default_deny_outbound": False, "tls_decrypt_enabled": False, "block_doh_dot_bypass": False, "block_tor_anonymizers": False, "edl_c2_sinkhole": False, "dlp_file_blocking": False, "allowed_high_risk_ports": [445, 4444]},
    ])
    assert res["egress_hardened"] is False
    assert res["open_egress_zones"] == 1
    assert "corp-users" in render_egress_dlp_c2_markdown(res)
