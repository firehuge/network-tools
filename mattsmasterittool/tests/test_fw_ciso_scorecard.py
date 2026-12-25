"""Unit tests for Unified Multi-Vendor Firewall & Network CISO Executive Scorecard."""
from app.p4 import fw_ciso_scorecard as C


def test_ciso_scorecard_rollup():
    cfg = (
        "set deviceconfig high-availability enabled yes\n"
        "set deviceconfig high-availability interface ha1 encryption enabled\n"
        "set deviceconfig high-availability interface ha1-backup ip-address 192.0.2.2\n"
        "set deviceconfig high-availability group state-synchronization enabled yes\n"
        "set deviceconfig high-availability group monitoring link-monitoring enabled yes\n"
        "set shared log-settings syslog SIEM-TLS server s1 transport SSL port 6514\n"
        "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.123\n"
        "set shared log-settings config match-list all send-syslog SIEM-TLS\n"
        "set rulebase security rules allow-web log-end yes\n"
        "set network ike crypto-profiles ike-crypto-profiles fips-ike hash sha256 encryption aes-256-cbc dh-group group14"
    )
    res = C.build_ciso_scorecard(cfg)
    assert res["vendor"] == "panos"
    assert len(res["domains"]) == 6
    assert res["omb_m2131_tier"] == "EL3"
    assert res["overall_score"] >= 80
    md = C.render_ciso_scorecard_markdown(res)
    assert "Unified Multi-Vendor Firewall & Network CISO Executive Scorecard" in md
