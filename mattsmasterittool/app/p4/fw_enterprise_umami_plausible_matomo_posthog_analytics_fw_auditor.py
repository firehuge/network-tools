"""Umami, Plausible, Matomo & PostHog Web-Analytics FW Auditor.

Evaluates enterprise firewall rulebases for Umami, Plausible, Matomo & PostHog Web-Analytics FW Auditor exposure,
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

MODULE_CODE = 'FWV189D'
PAGE_TITLE = 'Umami, Plausible, Matomo & PostHog Web-Analytics FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/SI-4, Public-Beacon vs Admin/ClickHouse Isolation'

COLS_UMAMI_PLAUSIBLE_MATOMO_POSTHOG_ANALYTICS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('ANLY-01', 'Umami / Plausible / Matomo / PostHog Admin UI Exposed on Same WAN Rule as Public Beacon', 'critical', 'Expose only /api/send or /e beacon paths via WAF; restrict analytics admin UI to SSO/VPN.'), ('ANLY-02', 'ClickHouse 8123/9000 or Kafka 9092 Event-Store Exposed Outside Analytics Subnet', 'critical', 'Pin ClickHouse 8123/9000, Kafka 9092, and PostgreSQL 5432 strictly to analytics app /32 hosts.'), ('ANLY-03', 'PostHog / Matomo Webhook or Plugin Worker Permitted Egress to Internal Mgmt/Metadata (SSRF)', 'high', 'Block analytics-tier egress to RFC1918 mgmt VLANs and cloud metadata endpoints.'), ('ANLY-04', 'Web-Analytics DMZ Permitted Unrestricted Outbound Internet Egress', 'high', 'Scope outbound egress strictly to GeoIP database updates, OIDC IdP, and approved webhook targets.'), ('ANLY-05', 'Unencrypted HTTP Analytics Admin or Cleartext ClickHouse Ingestion Permitted Across Zones', 'medium', 'Enforce HTTPS TLS 1.2+ and TLS-encrypted ClickHouse/Kafka transport.'), ('ANLY-06', 'Web-Analytics Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Umami/Plausible/Matomo/PostHog firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:umami-admin|plausible-admin|matomo-admin|posthog-admin).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:untrust|user-vlan|any)\\s+to\\s+analytics-db.*(?:clickhouse-8123|clickhouse-9000|kafka-9092).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+analytics-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+analytics-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:umami-http|plausible-http|clickhouse-plain).*action\\s+allow', re.I)),
    (5, re.compile('(?:umami|plausible|matomo|posthog|analytics-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule an1 from untrust to analytics-dmz service posthog-admin action allow log-end no\nrule an2 from user-vlan to analytics-db service clickhouse-8123 action allow\n',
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


@router.get("/network/umami-plausible-matomo-posthog-analytics-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/umami-plausible-matomo-posthog-analytics-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/umami-plausible-matomo-posthog-analytics-fw-sec/audit")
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
