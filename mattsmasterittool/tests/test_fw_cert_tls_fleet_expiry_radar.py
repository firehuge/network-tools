"""Unit tests for Firewall & Network TLS/IPsec Certificate Fleet Expiry Radar."""
from __future__ import annotations

from app.p4.fw_cert_tls_fleet_expiry_radar import (
    analyze_cert_tls_fleet_radar,
    render_cert_fleet_radar_markdown,
)


def test_cert_tls_fleet_radar_flags_expiring_and_healthy():
    res_bad = analyze_cert_tls_fleet_radar([
        {
            "device": "edge-fw-01",
            "vendor": "paloalto_panos",
            "cn": "vpn.example.org",
            "days_to_expiry": 4,
            "key_bits": 1024,
            "sig_alg": "sha1WithRSAEncryption",
            "tls_min": "1.1",
            "auto_renew": False,
        }
    ])
    assert res_bad["fleet_healthy"] is False
    assert res_bad["critical_expiring_count"] == 1
    assert res_bad["weak_crypto_count"] == 2
    assert res_bad["manual_only_count"] == 1
    assert "edge-fw-01" in render_cert_fleet_radar_markdown(res_bad)

    res_good = analyze_cert_tls_fleet_radar([
        {
            "device": "edge-fw-02",
            "vendor": "fortinet_fortios",
            "cn": "gw.example.org",
            "days_to_expiry": 120,
            "key_bits": 4096,
            "sig_alg": "sha384WithRSAEncryption",
            "tls_min": "1.3",
            "auto_renew": True,
        }
    ])
    assert res_good["fleet_healthy"] is True
    assert res_good["fleet_health_score"] == 100
