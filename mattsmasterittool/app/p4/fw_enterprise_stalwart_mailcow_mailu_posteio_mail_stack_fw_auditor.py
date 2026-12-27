"""Stalwart, Mailcow, Mailu & Poste-io Self-Hosted Mail-Stack FW Auditor.

Evaluates enterprise firewall rulebases for Stalwart, Mailcow, Mailu & Poste-io Self-Hosted Mail-Stack FW Auditor exposure,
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

MODULE_CODE = 'FWV183C'
PAGE_TITLE = 'Stalwart, Mailcow, Mailu & Poste-io Self-Hosted Mail-Stack FW Auditor'
STANDARDS = 'NIST SP 800-45/800-177 Trustworthy Email, NIST SP 800-53 SC-7/SC-8, RFC 8461 MTA-STS'

COLS_STALWART_MAILCOW_MAILU_POSTEIO_MAIL_STACK_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('MAIL-01', 'Mail-Stack Admin UI / ManageSieve 4190 Exposed to Untrusted WAN', 'critical', 'Restrict Stalwart/Mailcow/Mailu/Poste-io admin UIs and ManageSieve 4190 strictly to admin VPN/bastion.'), ('MAIL-02', 'Cleartext POP3 110 / IMAP 143 Permitted Across Untrusted Zones', 'critical', 'Block plaintext POP3 110 and IMAP 143; require IMAPS 993 and implicit-TLS SMTPS 465 / STARTTLS 587.'), ('MAIL-03', 'Internal User/Server VLANs Permitted Direct Outbound SMTP TCP 25 Bypassing Relay', 'high', 'Block outbound TCP 25 from all non-MTA subnets so malware cannot spam or bypass DLP/DKIM signing.'), ('MAIL-04', 'Mail-DMZ Permitted Lateral Access to Internal Directory/Database Subnets Without Scoping', 'high', 'Pin mail-DMZ east-west traffic strictly to LDAPS 636/OIDC and dedicated mail-DB ports.'), ('MAIL-05', 'Unauthenticated Internal SMTP Relay 25 Exposed to Guest or IoT VLANs', 'medium', 'Block guest/IoT subnets from reaching internal SMTP relay 25/587.'), ('MAIL-06', 'Mail-Stack Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Stalwart/Mailcow/Mailu/Poste-io SMTP/IMAP firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-4190|sieve-4190|stalwart-admin|mailcow-admin|mailu-admin|poste-admin).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:pop3-110|imap-143|tcp-110|tcp-143).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|app-tier|corp-lan)\\s+to\\s+untrust.*(?:smtp-25|tcp-25).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+mail-dmz\\s+to\\s+(?:internal|corp-lan|db-tier).*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:guest-vlan|iot-vlan)\\s+to\\s+mail-dmz.*(?:smtp-25|tcp-587).*action\\s+allow', re.I)),
    (5, re.compile('(?:stalwart|mailcow|mailu|poste-io|mail-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule ml1 from untrust to mail-dmz service tcp-4190 stalwart-admin action allow log-end no\nrule ml2 from user-vlan to untrust service smtp-25 action allow\n',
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


@router.get("/network/stalwart-mailcow-mailu-posteio-mail-stack-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/stalwart-mailcow-mailu-posteio-mail-stack-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/stalwart-mailcow-mailu-posteio-mail-stack-fw-sec/audit")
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
