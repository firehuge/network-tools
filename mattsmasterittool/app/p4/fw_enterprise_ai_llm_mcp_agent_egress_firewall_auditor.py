"""Enterprise AI / LLM / MCP Agent Egress Firewall & Prompt-Exfil Perimeter Auditor.

Evaluates network egress controls around enterprise AI inference, RAG, and MCP
tool-calling agent sandboxes: approved model/MCP FQDN allowlists, inline DLP/PII
prompt scrubbing, SSRF blocks to private RFC1918/IMDS, mTLS/OAuth2 MCP gateway
authentication, and SIEM agent-egress telemetry.
Aligned with OWASP Top 10 for LLM Applications, NIST AI RMF, and NIST SP 800-207.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AI_EGRESS = [
    ("ai_gateway_zone", "AI / LLM / MCP agent egress gateway or sandbox zone", "text"),
    ("ai_gateway_stack", "Stack (Kong AI Gateway, Palo Alto AI Runtime, Envoy MCP Proxy, Cloudflare AI)", "text"),
    ("approved_model_fqdn_only", "Egress firewall allows only approved enterprise LLM & MCP server FQDNs", "bool"),
    ("inline_dlp_prompt_scrubbing", "Inline DLP blocks secrets, API keys, PII and regulated data in prompts", "bool"),
    ("agent_ssrf_rfc1918_blocked", "Agent sandboxes blocked from RFC1918 internal subnets and cloud IMDS", "bool"),
    ("mcp_mtls_oauth_enforced", "MCP tool servers enforce mTLS or short-lived OAuth2 scoped tokens", "bool"),
    ("agent_egress_logs_siem", "All LLM prompt DLP blocks and MCP tool-call network logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified AI / LLM / MCP agent egress firewall findings", "text"),
]

_DEMO_AI_EGRESS = [
    {
        "ai_gateway_zone": "prod-ai-mcp-egress-gateway",
        "ai_gateway_stack": "Palo Alto AI Runtime Security + Envoy MCP Gateway",
        "approved_model_fqdn_only": True,
        "inline_dlp_prompt_scrubbing": True,
        "agent_ssrf_rfc1918_blocked": True,
        "mcp_mtls_oauth_enforced": True,
        "agent_egress_logs_siem": True,
    },
    {
        "ai_gateway_zone": "shadow-dev-agent-direct-egress",
        "ai_gateway_stack": "Unfiltered NAT Egress for Autonomous Agents",
        "approved_model_fqdn_only": False,
        "inline_dlp_prompt_scrubbing": False,
        "agent_ssrf_rfc1918_blocked": False,
        "mcp_mtls_oauth_enforced": False,
        "agent_egress_logs_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_ai_llm_mcp_egress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_AI_EGRESS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("approved_model_fqdn_only", False):
            risk += 25
            notes.append("AI/MCP agent sandboxes can call unapproved external LLM/webhook endpoints")
        if not item.get("inline_dlp_prompt_scrubbing", False):
            risk += 25
            notes.append("No inline DLP scrubbing for secrets, credentials or PII in outbound prompts")
        if not item.get("agent_ssrf_rfc1918_blocked", False):
            risk += 20
            notes.append("Tool-calling agent network permits SSRF into RFC1918 LAN or cloud IMDS")
        if not item.get("mcp_mtls_oauth_enforced", False):
            risk += 15
            notes.append("Internal MCP servers lack mTLS or short-lived OAuth2 token enforcement")
        if not item.get("agent_egress_logs_siem", False):
            risk += 15
            notes.append("AI gateway DLP blocks and MCP egress flows not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ai_gateway_zone": str(item.get("ai_gateway_zone", "unknown")),
            "ai_gateway_stack": str(item.get("ai_gateway_stack", "unknown")),
            "approved_model_fqdn_only": bool(item.get("approved_model_fqdn_only", False)),
            "inline_dlp_prompt_scrubbing": bool(item.get("inline_dlp_prompt_scrubbing", False)),
            "agent_ssrf_rfc1918_blocked": bool(item.get("agent_ssrf_rfc1918_blocked", False)),
            "mcp_mtls_oauth_enforced": bool(item.get("mcp_mtls_oauth_enforced", False)),
            "agent_egress_logs_siem": bool(item.get("agent_egress_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ai_llm_mcp_agent_egress_firewall_auditor",
        "standards": ["OWASP Top 10 for LLM", "NIST AI RMF", "NIST SP 800-207"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise AI / LLM / MCP Agent Egress Firewall & Prompt-Exfil Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **AI Egress Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Stack | FQDN Lock | Prompt DLP | Block SSRF | MCP mTLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ai_gateway_zone']} | {r['ai_gateway_stack']} | "
            f"{'Yes' if r['approved_model_fqdn_only'] else 'No'} | "
            f"{'Yes' if r['inline_dlp_prompt_scrubbing'] else 'No'} | "
            f"{'Yes' if r['agent_ssrf_rfc1918_blocked'] else 'No'} | "
            f"{'Yes' if r['mcp_mtls_oauth_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ai-llm-mcp-agent-egress-firewall/audit")
async def api_audit_ai_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ai_llm_mcp_egress(body.get("items"))


@router.post("/network/ai-llm-mcp-agent-egress-firewall.md", response_class=PlainTextResponse)
async def md_audit_ai_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ai_llm_mcp_egress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
