"""NocoDB, Baserow, Grist & Teable Low-Code Spreadsheet-DB FW Auditor.

Evaluates enterprise firewall rulebases for NocoDB, Baserow, Grist & Teable Low-Code Spreadsheet-DB FW Auditor exposure,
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

MODULE_CODE = 'FWV188D'
PAGE_TITLE = 'NocoDB, Baserow, Grist & Teable Low-Code Spreadsheet-DB FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/AC-4/SC-8, Least-Privilege DB Connector Segmentation'

COLS_NOCODB_BASEROW_GRIST_TEABLE_LOWCODE_DB_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('LCDB-01', 'NocoDB / Baserow / Grist 8484 / Teable Admin API Exposed Directly to WAN', 'critical', 'Restrict low-code spreadsheet-DB admin consoles behind SSO/WAF proxy; block raw WAN ports.'), ('LCDB-02', 'Low-Code DB Connector Tier Permitted Blanket Access to All Production Databases', 'critical', 'Pin low-code DB connector egress strictly to read-only replicas or dedicated schema /32 hosts.'), ('LCDB-03', 'Webhook / Formula-Fetcher Tier Permitted Egress to Internal Mgmt/Metadata (SSRF)', 'high', 'Block NocoDB/Baserow/Grist outbound webhooks from reaching RFC1918 mgmt and cloud metadata.'), ('LCDB-04', 'Low-Code DB Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Restrict outbound egress strictly to OIDC IdP, SMTP relay, and approved object-storage endpoints.'), ('LCDB-05', 'Unencrypted Database Connections (PostgreSQL/MySQL Without TLS) Permitted from Low-Code Tier', 'medium', 'Enforce TLS-encrypted DB connections and block cleartext DB protocols across zones.'), ('LCDB-06', 'Low-Code Spreadsheet-DB Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all NocoDB/Baserow/Grist/Teable firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:nocodb|baserow|tcp-8484|grist|teable).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+lowcode-dmz\\s+to\\s+prod-db-any.*action\\s+allow', re.I)),
    (2, re.compile('from\\s+lowcode-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+lowcode-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:pg-plain-5432|mysql-plain-3306|nocodb-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:nocodb|baserow|grist|teable|lowcode-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule lc1 from untrust to lowcode-dmz service tcp-8484 grist action allow log-end no\nrule lc2 from lowcode-dmz to prod-db-any action allow\n',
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


@router.get("/network/nocodb-baserow-grist-teable-lowcode-db-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/nocodb-baserow-grist-teable-lowcode-db-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/nocodb-baserow-grist-teable-lowcode-db-fw-sec/audit")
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
