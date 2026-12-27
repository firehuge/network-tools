"""Wallabag, Miniflux, FreshRSS & Linkding Reader-Archiver FW Auditor.

Evaluates enterprise firewall rulebases for Wallabag, Miniflux, FreshRSS & Linkding Reader-Archiver FW Auditor exposure,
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

MODULE_CODE = 'FWV190B'
PAGE_TITLE = 'Wallabag, Miniflux, FreshRSS & Linkding Reader-Archiver FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/SI-4, OWASP SSRF Feed-Fetcher Containment'

COLS_WALLABAG_MINIFLUX_FRESHRSS_LINKDING_READER_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('RDRS-01', 'Wallabag / Miniflux / FreshRSS / Linkding Admin UI Exposed Directly to WAN', 'critical', 'Restrict feed-reader and web-archiver UIs behind SSO/VPN/WAF proxy; block raw WAN access.'), ('RDRS-02', 'Feed-Fetcher / URL-Archiver Permitted Egress to Internal RFC1918 / Mgmt / Metadata (SSRF)', 'critical', 'Block Wallabag/Miniflux/FreshRSS/Linkding crawler egress to RFC1918, OOB mgmt, and metadata IPs.'), ('RDRS-03', 'Reader Database (PostgreSQL 5432 / MySQL 3306) Exposed Outside Reader App Subnet', 'high', 'Pin reader database ports strictly to reader-dmz /32 application hosts.'), ('RDRS-04', 'Reader-DMZ Permitted Unrestricted Outbound Egress Beyond HTTP/HTTPS 80/443', 'high', 'Restrict outbound crawler egress strictly to TCP 80/443 via egress proxy with private-IP deny.'), ('RDRS-05', 'Cleartext HTTP Admin or API Token Transport Permitted Across Zones', 'medium', 'Enforce HTTPS TLS 1.2+ for all reader web UIs, Fever/Google-Reader APIs, and bookmark APIs.'), ('RDRS-06', 'Reader & Web-Archiver Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Wallabag/Miniflux/FreshRSS/Linkding firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:wallabag|miniflux|freshrss|linkding).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+reader-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+reader-db.*(?:pg-5432|mysql-3306).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+reader-dmz\\s+to\\s+untrust.*service\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:wallabag-http|miniflux-http|freshrss-http|linkding-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:wallabag|miniflux|freshrss|linkding|reader-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule rd1 from untrust to reader-dmz service miniflux action allow log-end no\nrule rd2 from reader-dmz to mgmt-vlan action allow\n',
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


@router.get("/network/wallabag-miniflux-freshrss-linkding-reader-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/wallabag-miniflux-freshrss-linkding-reader-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/wallabag-miniflux-freshrss-linkding-reader-fw-sec/audit")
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
