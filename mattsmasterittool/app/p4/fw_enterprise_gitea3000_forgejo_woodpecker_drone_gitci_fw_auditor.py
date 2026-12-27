"""Gitea 3000, Forgejo, Woodpecker-CI & Drone-CI Self-Hosted Git/Runner FW Auditor.

Evaluates enterprise firewall rulebases for Gitea 3000, Forgejo, Woodpecker-CI & Drone-CI Self-Hosted Git/Runner FW Auditor exposure,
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

MODULE_CODE = "FWV180C"
PAGE_TITLE = "Gitea 3000, Forgejo, Woodpecker-CI & Drone-CI Self-Hosted Git/Runner FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-7/SA-10, SLSA Build L3 Network Isolation, OWASP CI/CD Top 10"

COLS_GITEA3000_FORGEJO_WOODPECKER_DRONE_GITCI_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('GITC-01', 'Woodpecker-CI gRPC 9000 / Drone Runner Control Port Exposed to WAN', 'critical', 'Restrict Woodpecker gRPC TCP 9000 and Drone RPC ports strictly to internal runner subnets over TLS.'), ('GITC-02', 'Gitea / Forgejo Direct HTTP 3000 Exposed to WAN Bypassing WAF/TLS Proxy', 'critical', 'Block direct WAN access to TCP 3000; terminate TLS + SSO/WAF on the edge reverse proxy.'), ('GITC-03', 'CI Build Runners Permitted Unrestricted Outbound Internet Egress', 'critical', 'Deny arbitrary WAN egress from CI runners; proxy only verified artifact/package registries.'), ('GITC-04', 'CI Runners Permitted Direct Access to Production DB or OOB Management', 'critical', 'Block lateral paths from ephemeral CI runners to production databases and OOB management VLANs.'), ('GITC-05', 'Unencrypted Git Protocol TCP 9418 Permitted Cross-Zone', 'high', 'Block cleartext git:// TCP 9418 everywhere; require HTTPS TLS 1.2+ or SSH.'), ('GITC-06', 'Self-Hosted Git/CI Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Git and CI-runner allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:woodpecker-grpc|drone-rpc|tcp-9000).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:gitea|forgejo|tcp-3000).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:ci-runners|woodpecker-agents|drone-runners)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:ci-runners|woodpecker-agents)\\s+to\\s+(?:prod-db|oob-mgmt).*action\\s+allow', re.I)),
    (4, re.compile('(?:tcp-9418|git-daemon).*action\\s+allow', re.I)),
    (5, re.compile('(?:gitea|forgejo|woodpecker|drone).*log-end\\s+no', re.I)),
]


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
                    "id": cid,
                    "title": title,
                    "severity": sev,
                    "evidence": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    score = max(0, int(round(((total - failed) / total) * 100))) if total else 100
    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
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


@router.get("/network/gitea3000-forgejo-woodpecker-drone-gitci-fw-sec", response_class=HTMLResponse)
async def page(request: Request) -> HTMLResponse:
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(c[0])}</th>"
        f"<td>{html.escape(c[1])}</td>"
        f"<td>{html.escape(c[2])}</td>"
        f"<td>{html.escape(c[3])}</td></tr>"
        for c in _CHECKS
    )
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/gitea3000-forgejo-woodpecker-drone-gitci-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/gitea3000-forgejo-woodpecker-drone-gitci-fw-sec/export.md", response_class=PlainTextResponse)
async def export_md() -> PlainTextResponse:
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, title, sev, _rem in _CHECKS:
        lines.append(f"| {cid} | {title} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/gitea3000-forgejo-woodpecker-drone-gitci-fw-sec/audit")
async def audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)
