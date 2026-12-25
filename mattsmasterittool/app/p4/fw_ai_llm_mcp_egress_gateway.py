"""AI / LLM Inference & MCP Egress Gateway Network Micro-Perimeter Auditor.

Audits enterprise AI/LLM inference clusters, agentic MCP gateways, and egress proxy/firewall
policies (Envoy AI Gateway, Kong AI Gateway, PAN-OS AI Runtime Security, Cloudflare AI Gateway,
AWS Bedrock PrivateLink) against OWASP LLM Top 10, NIST AI RMF 1.0, and NIST SP 800-53 SC-7/AC-4.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_AI_MCP_EGRESS = (
    ("score", "0-100 AI / LLM & MCP Egress Gateway Security posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("ai_egress_hardened", "Whether AI/LLM/MCP egress meets NIST AI RMF & OWASP LLM baseline", "bool"),
    ("vendor_detected", "Detected AI gateway / firewall platform"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("envoy_ai_gateway", re.compile(r"\b(envoy-ai-gateway|mcp-proxy|llm-egress|ext_proc)\b", re.I)),
    ("panos_ai_runtime", re.compile(r"\b(ai-runtime-security|panos-ai|llm-dlp-profile)\b", re.I)),
    ("kong_ai_gateway", re.compile(r"\b(kong-ai|ai-proxy|ai-prompt-guard)\b", re.I)),
    ("cloudflare_ai_gw", re.compile(r"\b(cloudflare-ai-gateway|ai-gateway)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def audit_ai_llm_mcp_egress_gateway(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit AI/LLM inference and MCP egress gateway network security controls."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Unrestricted outbound internet egress from AI/GPU/agent subnet (SSRF / exfil risk)
    if re.search(r"\b(ai-subnet.*egress\s+any|mcp-egress\s+allow-all|outbound\s+0\.0\.0\.0/0\s+allow|ssrf-filter\s+off)\b", text, re.I):
        _add(
            "AIGW-001",
            "critical",
            "AI/LLM inference or MCP agent subnet permits unrestricted outbound internet egress",
            "OWASP LLM07 / NIST SC-7",
            "Enforce default-deny egress on AI/agent subnets and route all external calls through an allowlisted AI/MCP gateway.",
        )

    # 2. Missing explicit FQDN / MCP server allowlist
    has_allowlist = bool(re.search(r"\b(mcp-allowlist|domain-allowlist|approved-llm-endpoints|fqdn-allowlist|ssrf-block-rfc1918)\b", text, re.I))
    if not has_allowlist:
        _add(
            "AIGW-002",
            "high",
            "No explicit FQDN allowlist or RFC1918/metadata SSRF blocklist enforced on MCP/LLM egress",
            "OWASP LLM07 / NIST AC-4",
            "Allowlist only approved model and MCP server FQDNs and block metadata/RFC1918 SSRF targets at the egress proxy.",
        )

    # 3. Missing inline DLP / PII / secret redaction on outbound LLM prompts
    has_dlp = bool(re.search(r"\b(dlp|pii-redact|prompt-guard|secret-scan|cui-filter|llm-dlp)\b", text, re.I))
    if not has_dlp:
        _add(
            "AIGW-003",
            "critical",
            "Outbound LLM/MCP traffic lacks inline DLP, PII, CUI, or credential redaction inspection",
            "OWASP LLM06 / NIST SC-7 & SI-4",
            "Enable inline DLP and secret/PII redaction on the AI egress gateway before prompts leave the enclave.",
        )

    # 4. Missing gateway-brokered mTLS / vault credential injection (raw API keys on hosts)
    has_broker = bool(re.search(r"\b(mtls|vault-inject|credential-broker|token-exchange|short-lived-jwt)\b", text, re.I))
    if not has_broker:
        _add(
            "AIGW-004",
            "high",
            "AI/MCP gateway lacks mTLS client identity and brokered credential injection",
            "NIST IA-3 / IA-5",
            "Authenticate agents to the AI gateway via mTLS and inject upstream model/MCP API keys at the gateway from Vault.",
        )

    # 5. Missing token/request rate-limiting & circuit-breaker guardrails
    has_rate = bool(re.search(r"\b(rate-limit|token-quota|circuit-breaker|max-tokens-per-min|budget-cap)\b", text, re.I))
    if not has_rate:
        _add(
            "AIGW-005",
            "medium",
            "AI/MCP egress gateway lacks request/token rate-limiting and runaway-agent circuit breakers",
            "OWASP LLM04 / NIST SC-5",
            "Enforce per-agent token quotas, RPM limits, and automatic circuit breakers to contain runaway loops or DoS.",
        )

    # 6. Missing structured prompt/tool-call egress audit logging to SIEM
    has_log = bool(re.search(r"\b(audit-log|siem|syslog|mcp-audit|prompt-log)\b", text, re.I))
    if not has_log:
        _add(
            "AIGW-006",
            "low",
            "AI/LLM requests and MCP tool-call egress metadata are not logged to centralized SIEM",
            "NIST AI RMF / AU-2",
            "Log agent identity, destination MCP/model endpoint, DLP verdict, and token counts to SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "ai_egress_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_ai_mcp_egress_markdown(result: dict[str, Any]) -> str:
    """Render AI / LLM & MCP Egress Gateway Security audit as Markdown."""
    lines = [
        "# AI / LLM Inference & MCP Egress Gateway Network Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **AI/MCP Egress Hardened:** {'YES' if result['ai_egress_hardened'] else 'NO'}",
        f"- **Platform Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No AI/LLM/MCP egress findings detected. Meets NIST AI RMF & OWASP LLM baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ai-llm-mcp-egress-gateway/audit")
async def api_ai_mcp_egress_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_ai_llm_mcp_egress_gateway(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/ai-llm-mcp-egress-gateway/audit.md")
async def ui_ai_mcp_egress_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ai_llm_mcp_egress_gateway(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported AI / LLM & MCP Egress Gateway Security Audit ({res['score']}/100)")
    return Response(
        render_ai_mcp_egress_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ai-llm-mcp-egress-gateway-audit.md"'},
    )
