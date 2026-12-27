"""Traccar GPS, Fleetbase & OpenBoxes Fleet-Telemetry & Logistics WMS FW Auditor.

Evaluates enterprise firewall rulebases for Traccar GPS, Fleetbase & OpenBoxes Fleet-Telemetry & Logistics WMS FW Auditor exposure,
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

MODULE_CODE = 'FWV197D'
PAGE_TITLE = 'Traccar GPS, Fleetbase & OpenBoxes Fleet-Telemetry & Logistics WMS FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/SI-4, GPS/AVL Telemetry Ingest & Supply-Chain WMS Isolation'

COLS_TRACCAR_FLEETBASE_OPENBOXES_WMS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('FLET-01', 'Traccar 8082 / Fleetbase / OpenBoxes Admin Console Exposed Directly to WAN', 'critical', 'Separate cellular GPS tracker ingest ports from admin web consoles placed behind VPN/SSO + WAF.'), ('FLET-02', 'Fleet-Telemetry / WMS DMZ Permitted Lateral Access to Corp LAN or Mgmt VLAN', 'critical', 'Block fleet-dmz from reaching mgmt-vlan, oob-mgmt, corp-lan, and RFC1918-any.'), ('FLET-03', 'Fleet/WMS Backend DB (MySQL 3306 / Postgres 5432 / Redis 6379) Exposed Outside Fleet Tier', 'high', 'Pin fleet-telemetry and WMS database ports strictly to fleet-dmz /32 application servers.'), ('FLET-04', 'Fleet-Telemetry / WMS DMZ Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist fleet-dmz egress strictly to approved geocoding/map APIs, carrier EDI, and OIDC IdP.'), ('FLET-05', 'Unencrypted HTTP Fleet/WMS UI or Cleartext Tracker WebSocket Permitted Across Zones', 'medium', 'Enforce HTTPS/TLS 1.3 across all Traccar, Fleetbase, and OpenBoxes console and API flows.'), ('FLET-06', 'Fleet-Telemetry & Logistics WMS Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all fleet-dmz and GPS-ingest firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:traccar-admin|fleetbase|openboxes).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+fleet-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|corp-lan|rfc1918-any).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+fleet-db.*(?:mysql-3306|postgres-5432|redis-6379).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+fleet-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:traccar-http|fleetbase-http|openboxes-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:traccar-admin|fleetbase|openboxes|fleet-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": "rule t1 from untrust to fleet-dmz service traccar-admin action allow log-end no\nrule t2 from fleet-dmz to mgmt-vlan action allow\n",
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


@router.get("/network/traccar-fleetbase-openboxes-wms-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/traccar-fleetbase-openboxes-wms-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/traccar-fleetbase-openboxes-wms-fw-sec/audit")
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
