"""n8n, Activepieces & Huginn Low-Code Workflow-Automation FW Auditor.

Evaluates enterprise firewall rulebases for n8n, Activepieces & Huginn Low-Code Workflow-Automation FW Auditor exposure,
lateral-movement segmentation, egress scoping, TLS/mTLS enforcement, and
session-end logging hygiene.
"""
from __future__ import annotations

import html
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = 'FWV188C'
PAGE_TITLE = 'n8n, Activepieces & Huginn Low-Code Workflow-Automation FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/AC-4/SI-4, OWASP SSRF & Automation Pivot Containment'

COLS_N8N_ACTIVEPIECES_HUGINN_WORKFLOW_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('WKFL-01', 'n8n 5678 / Activepieces / Huginn Workflow-Editor Exposed Directly to WAN', 'critical', 'Separate public webhook ingress from editor UI; restrict n8n 5678/Activepieces editor to SSO/VPN.'), ('WKFL-02', 'Workflow HTTP-Request Worker Permitted Unrestricted Egress to Internal Mgmt/Metadata (SSRF Pivot)', 'critical', 'Block workflow-worker egress to OOB mgmt, RFC1918 admin subnets, and cloud metadata endpoints.'), ('WKFL-03', 'Unencrypted HTTP Webhook-Trigger Endpoint Exposed to Untrusted WAN', 'high', 'Require HTTPS TLS 1.2+ with HMAC/header authentication on all n8n/Activepieces webhook endpoints.'), ('WKFL-04', 'Workflow-Automation Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist outbound egress strictly to approved SaaS/API FQDNs used by production workflows.'), ('WKFL-05', 'Queue-Mode Redis 6379 or Worker RPC Exposed Outside Workflow Subnet', 'medium', 'Pin n8n/Activepieces Redis 6379 and PostgreSQL 5432 strictly to workflow-tier /32 hosts.'), ('WKFL-06', 'Workflow-Automation Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all n8n/Activepieces/Huginn firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-5678|n8n-editor|activepieces|huginn).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+workflow-tier\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('(?:n8n-webhook-http|workflow-http-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+workflow-tier\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+workflow-db.*(?:redis-6379|pg-5432).*action\\s+allow', re.I)),
    (5, re.compile('(?:n8n|activepieces|huginn|workflow-tier).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule wf1 from untrust to workflow-tier service tcp-5678 n8n-editor action allow log-end no\nrule wf2 from workflow-tier to mgmt-vlan action allow\n',
}


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    device = str(cfg.get("device") or "edge-fw-01").strip()
    config_text = str(cfg.get("config_text") or "")
    lines = [ln.strip() for ln in config_text.splitlines() if ln.strip()]

    findings: list[dict[str, str]] = []
    seen: set[int] = set()
    for line in lines:
        for idx, pat in _PATTERNS:
            if idx not in seen and pat.search(line):
                seen.add(idx)
                cid, title, sev, rem = _CHECKS[idx]
                findings.append({
                    "check_id": cid,
                    "severity": sev,
                    "title": title,
                    "matched_line": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    weights = {"critical": 25, "high": 15, "medium": 10}
    penalty = sum(weights.get(f["severity"], 10) for f in findings)
    score = max(0, 100 - penalty)
    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "device": device,
        "total_checks": total,
        "failed_checks": failed,
        "score": score,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Device**: `{res.get('device')}` | **Score**: `{res.get('score')}/100` | **Status**: `{res.get('status')}`",
        f"- **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (all policy checks passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/n8n-activepieces-huginn-workflow-fw-sec", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_SAMPLE_PAYLOAD)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>All checks passed</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Device: <code>{html.escape(sample['device'])}</code> | Score: <strong>{sample['score']}/100</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/n8n-activepieces-huginn-workflow-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/n8n-activepieces-huginn-workflow-fw-sec/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
