"""Unit tests for Enterprise WAF, OpenAPI Schema & Bot-Defense Auditor."""
from __future__ import annotations

from app.p4.fw_waf_api_schema_bot_defense import (
    audit_waf_api_schema_bot_defense,
    render_waf_api_bot_markdown,
)


def test_waf_api_schema_bot_defense_hardened_and_weak():
    hardened = """
    big-ip awaf blocking
    openapi schema-validation
    graphql-depth 8 disable-introspection
    bot-defense credential-stuffing rate-limit
    owasp-crs data-guard pii-mask
    syslog siem
    """
    res_good = audit_waf_api_schema_bot_defense(hardened)
    assert res_good["score"] == 100
    assert res_good["waf_hardened"] is True
    assert res_good["vendor_detected"] == "f5_awaf"

    weak = """
    enforcement-mode transparent
    """
    res_bad = audit_waf_api_schema_bot_defense(weak)
    assert res_bad["score"] < 40
    assert {"WAF-001", "WAF-002", "WAF-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "WAF-001" in render_waf_api_bot_markdown(res_bad)
