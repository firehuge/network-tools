"""CiviCRM, GiveWP & OpenCollective Donor-CRM & Fundraising FW Auditor.

Evaluates enterprise firewall rulebases for CiviCRM, GiveWP & OpenCollective Donor-CRM & Fundraising FW Auditor exposure,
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

MODULE_CODE = 'FWV198C'
PAGE_TITLE = 'CiviCRM, GiveWP & OpenCollective Donor-CRM & Fundraising FW Auditor'
STANDARDS = 'PCI DSS v4.0 Req 1.3, NIST SP 800-53 SC-7/SC-8, Donor PII & Payment-Webhook Isolation'

COLS_CIVICRM_GIVEWP_OPENCOLLECTIVE_DONOR_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('DONR-01', 'CiviCRM / GiveWP / OpenCollective Admin Portal Exposed Directly to WAN', 'critical', 'Separate public donation forms behind WAF from donor-CRM admin consoles behind SSO/VPN.'), ('DONR-02', 'Donor-CRM / Fundraising DMZ Permitted Lateral Access to Mgmt or Finance VLANs', 'critical', 'Block donor-dmz from reaching mgmt-vlan, oob-mgmt, corp-lan, and RFC1918-any.'), ('DONR-03', 'Donor PII Backend DB (MySQL 3306 / Postgres 5432) Exposed Outside Donor-CRM Tier', 'high', 'Pin CiviCRM/OpenCollective database ports strictly to donor-dmz /32 web servers.'), ('DONR-04', 'Donor-CRM DMZ Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist donor-dmz egress strictly to approved payment processors (PSP), SMTP, and OIDC IdP.'), ('DONR-05', 'Unencrypted HTTP Donation Form or Cleartext PSP Webhook Permitted Across Zones', 'medium', 'Enforce HTTPS/TLS 1.3 across all CiviCRM, GiveWP, and OpenCollective flows.'), ('DONR-06', 'Donor-CRM & Fundraising Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all donor-dmz and PII-database firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:civicrm-admin|givewp-admin|opencollective-admin).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+donor-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|corp-lan|rfc1918-any).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+donor-db.*(?:mysql-3306|postgres-5432).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+donor-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:civicrm-http|givewp-http|donor-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:civicrm-admin|givewp-admin|opencollective-admin|donor-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": "rule c1 from untrust to donor-dmz service civicrm-admin action allow log-end no\nrule c2 from donor-dmz to mgmt-vlan action allow\n",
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


@router.get("/network/civicrm-givewp-opencollective-donor-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/civicrm-givewp-opencollective-donor-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/civicrm-givewp-opencollective-donor-fw-sec/audit")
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
