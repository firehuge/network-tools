"""Unit tests for AI / LLM Inference & MCP Egress Gateway Network Security Auditor."""
from __future__ import annotations

from app.p4.fw_ai_llm_mcp_egress_gateway import (
    audit_ai_llm_mcp_egress_gateway,
    render_ai_mcp_egress_markdown,
)


def test_ai_llm_mcp_egress_gateway_hardened_and_weak():
    hardened = """
    envoy-ai-gateway mcp-proxy
     mcp-allowlist approved-llm-endpoints ssrf-block-rfc1918
     llm-dlp pii-redact secret-scan cui-filter
     mtls vault-inject credential-broker
     rate-limit token-quota circuit-breaker
     mcp-audit audit-log siem
    """
    res_good = audit_ai_llm_mcp_egress_gateway(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["ai_egress_hardened"] is True
    assert res_good["vendor_detected"] == "envoy_ai_gateway"
    assert res_good["findings_count"] == 0

    weak = """
    ai-subnet egress any
    mcp-egress allow-all
    ssrf-filter off
    """
    res_bad = audit_ai_llm_mcp_egress_gateway(weak)
    assert res_bad["score"] < 40
    assert res_bad["ai_egress_hardened"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"AIGW-001", "AIGW-002", "AIGW-003", "AIGW-004"} <= ids

    md = render_ai_mcp_egress_markdown(res_bad)
    assert "AI / LLM Inference & MCP Egress Gateway" in md
    assert "AIGW-001" in md
