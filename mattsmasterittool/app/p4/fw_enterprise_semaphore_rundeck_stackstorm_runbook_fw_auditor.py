"""Semaphore UI, Rundeck & StackStorm Runbook-Automation FW Auditor.

Evaluates enterprise firewall rulebases for Semaphore UI, Rundeck & StackStorm Runbook-Automation FW Auditor exposure,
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

MODULE_CODE = 'FWV193C'
PAGE_TITLE = 'Semaphore UI, Rundeck & StackStorm Runbook-Automation FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/AC-6/AU-2, Privileged SSH/WinRM Orchestrator Isolation'

COLS_SEMAPHORE_RUNDECK_STACKSTORM_RUNBOOK_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('RNBK-01', 'Semaphore UI 3000 / Rundeck 4440 / StackStorm Console Exposed Directly to WAN', 'critical', 'Never expose privileged runbook orchestrators to WAN; restrict strictly to PAW/bastion VPN.'), ('RNBK-02', 'Runbook Orchestrator Permitted Blanket SSH 22 / WinRM 5986 to Any Internal Subnet', 'critical', 'Scope SSH/WinRM egress strictly to approved target server groups per environment tier.'), ('RNBK-03', 'Unauthenticated Webhook / Sensor Trigger Endpoint Exposed to Untrusted Zones', 'high', 'Require mTLS or HMAC-signed webhook ingress strictly from approved CI/alerting /32 hosts.'), ('RNBK-04', 'Runbook-Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Restrict outbound egress strictly to private Git repos, Ansible Galaxy/PyPI mirrors, and IdP.'), ('RNBK-05', 'Unencrypted HTTP Runbook UI or Cleartext WinRM 5985 Permitted Across Zones', 'medium', 'Enforce HTTPS TLS 1.2+ for UI/API and WinRM HTTPS 5986 / SSHv2 key-auth for execution.'), ('RNBK-06', 'Runbook-Automation Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Semaphore UI/Rundeck/StackStorm firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:semaphore-ui|tcp-4440|rundeck|stackstorm).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+runbook-tier\\s+to\\s+any.*(?:ssh-22|winrm-5986|service\\s+any).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:untrust|any)\\s+to\\s+runbook-tier.*webhook.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+runbook-tier\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:rundeck-http|winrm-5985|semaphore-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:semaphore-ui|rundeck|stackstorm|runbook-tier).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule rb1 from untrust to runbook-tier service rundeck action allow log-end no\nrule rb2 from runbook-tier to any service ssh-22 action allow\n',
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


@router.get("/network/semaphore-rundeck-stackstorm-runbook-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/semaphore-rundeck-stackstorm-runbook-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/semaphore-rundeck-stackstorm-runbook-fw-sec/audit")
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
