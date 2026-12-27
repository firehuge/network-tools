"""Uptime-Kuma, Gatus, Statping & Kener Synthetic-Prober FW Auditor.

Evaluates enterprise firewall rulebases for Uptime-Kuma, Gatus, Statping & Kener Synthetic-Prober FW Auditor exposure,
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

MODULE_CODE = 'FWV183D'
PAGE_TITLE = 'Uptime-Kuma, Gatus, Statping & Kener Synthetic-Prober FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SI-4/AC-4, OWASP SSRF Prevention, Zero-Trust Monitoring'

COLS_UPTIME_KUMA_GATUS_STATPING_KENER_PROBER_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('PRB-01', 'Uptime-Kuma 3001 / Gatus / Statping / Kener Admin Console Exposed to WAN', 'critical', 'Publish only read-only public status pages externally; restrict admin consoles to SSO/VPN jump VLAN.'), ('PRB-02', 'Synthetic-Prober Subnet Permitted Unrestricted Egress to Internal RFC1918 / Admin VLANs (SSRF Pivot)', 'critical', 'Block prober egress to OOB/management/cloud-metadata ranges; allowlist only explicit health-check targets.'), ('PRB-03', 'Unencrypted HTTP Alert Webhooks Permitted from Prober Tier', 'high', 'Require HTTPS TLS 1.2+ with signed webhook secrets for Slack/PagerDuty/ntfy/Gotify alerts.'), ('PRB-04', 'Prober Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Scope prober outbound egress to monitored external FQDNs and authorized notification endpoints.'), ('PRB-05', 'Docker-Socket or Local-Agent TCP 2375 Exposed to Prober Subnet', 'medium', 'Block unauthenticated Docker API 2375 from monitoring/prober subnets; use read-only socket proxy.'), ('PRB-06', 'Synthetic-Prober Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Uptime-Kuma/Gatus/Statping/Kener firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-3001|uptime-kuma|gatus-admin|statping-admin|kener-admin).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:prober-tier|monitoring-dmz)\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('(?:webhook-http-80|alert-http-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:prober-tier|monitoring-dmz)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:prober-tier|monitoring-dmz).*(?:docker-2375|tcp-2375).*action\\s+allow', re.I)),
    (5, re.compile('(?:uptime-kuma|gatus|statping|kener|prober-tier).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule pr1 from untrust to prober-tier service tcp-3001 uptime-kuma action allow log-end no\nrule pr2 from prober-tier to mgmt-vlan action allow\n',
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


@router.get("/network/uptime-kuma-gatus-statping-kener-prober-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/uptime-kuma-gatus-statping-kener-prober-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/uptime-kuma-gatus-statping-kener-prober-fw-sec/audit")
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
