"""Unit tests for Multi-Vendor Firewall Logging & SIEM Telemetry Auditor."""
from app.p4 import fw_siem_logging as S


def test_siem_logging_el3_and_el0():
    good = S.audit_siem_logging(
        "set shared log-settings syslog SIEM-TLS server s1 transport SSL port 6514\n"
        "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.123\n"
        "set shared log-settings config match-list all send-syslog SIEM-TLS\n"
        "set rulebase security rules allow-web log-end yes"
    )
    assert good["vendor"] == "panos" and good["omb_m2131_tier"] == "EL3" and good["siem_ready"] is True and good["logging_score"] == 100

    bad = S.audit_siem_logging("snmp-server community public RO\nhostname edge-rtr")
    assert bad["omb_m2131_tier"] == "EL0" and bad["siem_ready"] is False and bad["logging_score"] < 40
    md = S.render_siem_logging_markdown(bad)
    assert "OMB M-21-31" in md and "snmp_v3_telemetry_hygiene" in md
