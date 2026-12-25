"""Unit tests for NGFW L7 App-ID & User-ID Identity Firewall Auditor."""
from __future__ import annotations

from app.p4.fw_appid_l7_identity_firewall import (
    audit_appid_l7_identity_firewall,
    render_appid_identity_markdown,
)


def test_appid_l7_identity_firewall_hardened_and_weak():
    hardened = """
    user-id source-user ad-group-eng
    application-default app-id ssl
    block-tor high-risk-apps deny
    ssl-forward-proxy decryption-policy
    log-end yes syslog siem
    """
    res_good = audit_appid_l7_identity_firewall(hardened)
    assert res_good["score"] == 100
    assert res_good["l7_identity_hardened"] is True
    assert res_good["vendor_detected"] == "paloalto_panos"

    weak = """
    application any action allow
    utm-status disable
    """
    res_bad = audit_appid_l7_identity_firewall(weak)
    assert res_bad["score"] < 40
    assert {"APPID-001", "APPID-002", "APPID-003", "APPID-004"} <= {f["id"] for f in res_bad["findings"]}
    assert "APPID-001" in render_appid_identity_markdown(res_bad)
