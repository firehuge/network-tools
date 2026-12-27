"""Ollama 11434, vLLM 8000, LiteLLM 4000 & NIM Enterprise LLM-Inference FW Auditor.

Offline-first enterprise firewall security auditor aligned with OWASP LLM Top 10 (LLM06/LLM08), NIST AI RMF 1.0, NIST SP 800-53 SC-7/AC-4.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_OLLAMA11434_VLLM8000_LITELLM4000_LLM_API_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('LLMF-01', 'Unauthenticated Ollama API TCP 11434 Exposed to WAN or User VLANs', 'critical', 'Block TCP 11434 from untrusted/user subnets; front Ollama exclusively with an authenticated TLS API gateway.'), ('LLMF-02', 'vLLM / NVIDIA NIM Inference Port TCP 8000 Exposed Without Gateway', 'critical', 'Restrict GPU inference TCP 8000 strictly to internal AI-gateway/orchestrator host IPs over mTLS.'), ('LLMF-03', 'LiteLLM Proxy Admin TCP 4000 Exposed Outside Authorized App Tier', 'high', 'Restrict LiteLLM TCP 4000 to approved internal services and OOB admin bastions with API-key/OIDC auth.'), ('LLMF-04', 'GPU Inference Cluster Permitted Unrestricted Outbound WAN Egress', 'critical', 'Block direct internet egress from GPU inference nodes to prevent model-weight theft and prompt SSRF exfil.'), ('LLMF-05', 'Unencrypted Cleartext Inference Traffic Permitted Across Zones', 'medium', 'Require TLS 1.2+ / mTLS on all cross-zone LLM inference and embedding API flows.'), ('LLMF-06', 'AI Inference Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all LLM-inference allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*11434.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*tcp-8000.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*4000.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+gpu-ai-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:11434|8000|4000)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "OWASP LLM Top 10 (LLM06/LLM08), NIST AI RMF 1.0, NIST SP 800-53 SC-7/AC-4",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/ollama11434-vllm8000-litellm4000-llm-api-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Ollama 11434, vLLM 8000, LiteLLM 4000 & NIM Enterprise LLM-Inference FW Auditor")
    esc_std = html.escape("OWASP LLM Top 10 (LLM06/LLM08), NIST AI RMF 1.0, NIST SP 800-53 SC-7/AC-4")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ollama11434-vllm8000-litellm4000-llm-api-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Ollama 11434, vLLM 8000, LiteLLM 4000 & NIM Enterprise LLM-Inference FW Auditor", "", "Standards: OWASP LLM Top 10 (LLM06/LLM08), NIST AI RMF 1.0, NIST SP 800-53 SC-7/AC-4", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ollama11434-vllm8000-litellm4000-llm-api-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
