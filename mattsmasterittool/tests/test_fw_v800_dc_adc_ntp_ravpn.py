"""Tests for MMIT v8.0+ DC Microsegmentation, ADC VIP TLS/WAF, NTP/NTS & Remote Access VPN suite."""
from app.p4.fw_microsegmentation_east_west_auditor import audit_microsegmentation, render_microsegmentation_md
from app.p4.fw_load_balancer_tls_waf_vip_auditor import audit_adc_vips, render_adc_vips_md
from app.p4.fw_network_time_ntp_ptp_integrity_auditor import audit_ntp_integrity, render_ntp_integrity_md
from app.p4.fw_vpn_remote_access_mfa_posture_auditor import audit_remote_access_vpn, render_remote_access_vpn_md


def test_microsegmentation_east_west_auditor():
    res = audit_microsegmentation()
    assert res["segments_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert 445 in res["rows"][2]["lateral_ports_exposed"]
    md = render_microsegmentation_md(res)
    assert "Data Center Microsegmentation" in md
    assert "seg-prod-cde-db-01" in md


def test_adc_vip_tls_waf_auditor():
    res = audit_adc_vips()
    assert res["vips_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert res["rows"][2]["min_tls_version"] == "1.0"
    md = render_adc_vips_md(res)
    assert "ADC / Load Balancer VIP TLS & WAF Audit" in md
    assert "vip-portal-ext-443" in md


def test_ntp_ptp_time_integrity_auditor():
    res = audit_ntp_integrity()
    assert res["devices_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert res["rows"][2]["clock_drift_ms"] > 500
    md = render_ntp_integrity_md(res)
    assert "NTP/NTS & Cryptographic Time-Sync" in md
    assert "fw-edge-primary-01" in md


def test_remote_access_vpn_mfa_posture_auditor():
    res = audit_remote_access_vpn()
    assert res["gateways_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert res["rows"][2]["legacy_proto_enabled"] is True
    md = render_remote_access_vpn_md(res)
    assert "Remote Access VPN MFA, Device Posture & Split-Tunnel Audit" in md
    assert "vpn-us-east-gp-01" in md
