"""Weblate, Tolgee & Mozilla Pontoon Translation/i18n TMS FW Auditor.

Evaluates enterprise firewall rulebases for Weblate, Tolgee & Mozilla Pontoon Translation/i18n TMS FW Auditor exposure,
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

MODULE_CODE = 'FWV197C'
PAGE_TITLE = 'Weblate, Tolgee & Mozilla Pontoon Translation/i18n TMS FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/CM-3/SI-4, Supply-Chain Localization Git-Sync Containment'

COLS_WEBLATE_TOLGEE_PONTOON_I18N_TMS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('I18N-01', 'Weblate / Tolgee / Mozilla Pontoon Translation Portal Exposed Directly to WAN', 'critical', 'Restrict enterprise localization TMS portals behind SSO/VPN/WAF to prevent supply-chain string tampering.'), ('I18N-02', 'TMS Git-Webhook / Machine-Translation Fetcher Permitted Access to Mgmt/Metadata (SSRF)', 'critical', 'Block i18n-dmz from reaching mgmt-vlan, oob-mgmt, RFC1918-any, and cloud metadata IPs.'), ('I18N-03', 'TMS Backend DB (Postgres 5432 / Redis 6379) Exposed Outside Localization Tier', 'high', 'Pin Weblate/Tolgee/Pontoon DB and Celery/Redis ports strictly to i18n-dmz /32 hosts.'), ('I18N-04', 'Localization TMS DMZ Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist i18n-dmz egress strictly to approved Git remotes, translation APIs, and OIDC IdP.'), ('I18N-05', 'Unencrypted HTTP TMS Portal or Cleartext Git-Sync Permitted Across Zones', 'medium', 'Enforce HTTPS/SSH-Key TLS across all Weblate, Tolgee, and Pontoon endpoints.'), ('I18N-06', 'Localization TMS Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all i18n-dmz and Git-sync firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:weblate|tolgee|pontoon).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+i18n-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+i18n-db.*(?:postgres-5432|redis-6379).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+i18n-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:weblate-http|tolgee-http|pontoon-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:weblate|tolgee|pontoon|i18n-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": "rule w1 from untrust to i18n-dmz service weblate action allow log-end no\nrule w2 from i18n-dmz to mgmt-vlan action allow\n",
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


@router.get("/network/weblate-tolgee-pontoon-i18n-tms-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/weblate-tolgee-pontoon-i18n-tms-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/weblate-tolgee-pontoon-i18n-tms-fw-sec/audit")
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
