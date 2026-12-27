"""Coolify 8000, CapRover 3000, Dokploy & Dokku PaaS Firewall Auditor.

Evaluates enterprise firewall rulebases for Coolify 8000, CapRover 3000, Dokploy & Dokku PaaS Firewall Auditor exposure,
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

MODULE_CODE = "FWV178B"
PAGE_TITLE = "Coolify 8000, CapRover 3000, Dokploy & Dokku PaaS Firewall Auditor"
STANDARDS = "NIST SP 800-53 SC-7/AC-4/CM-7, CIS Docker & PaaS Hardening, OWASP API Top 10"

COLS_COOLIFY_CAPROVER_DOKPLOY_DOKKU_PAAS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('PAAS-01', 'Coolify 8000 / CapRover 3000 / Dokploy Control-Plane UI Exposed to WAN', 'critical', 'Block direct WAN access to PaaS dashboards (TCP 8000/3000); enforce OOB VPN or SSO reverse proxy.'), ('PAAS-02', 'Dokku / PaaS SSH Deploy Endpoint TCP 22 Exposed Without Source Allowlist', 'critical', 'Restrict Dokku/Coolify SSH deploy ports strictly to CI runner and bastion /32 IPs.'), ('PAAS-03', 'Remote Docker Engine / Buildkit Socket TCP 2375 Exposed Cross-Zone', 'critical', 'Block plaintext Docker TCP 2375 everywhere and enforce mTLS TCP 2376 inside the build VLAN only.'), ('PAAS-04', 'PaaS App-Tenant Containers Permitted Unrestricted Outbound WAN Egress', 'high', 'Deny arbitrary outbound internet egress from PaaS app subnets; proxy approved package registries.'), ('PAAS-05', 'Managed PaaS Database Services Reachable Across Unrelated App Tenants', 'high', 'Segment each PaaS tenant database onto an isolated VLAN/policy with explicit app-to-DB rules.'), ('PAAS-06', 'Self-Hosted PaaS Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all PaaS control-plane and tenant firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:coolify|caprover|dokploy|tcp-8000|tcp-3000).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:dokku-ssh|paas-ssh|tcp-22).*action\\s+allow', re.I)),
    (2, re.compile('(?:tcp-2375|docker-2375|buildkit-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:paas-apps|dokku-apps|coolify-apps)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:paas-apps|user-vlan).*to\\s+paas-db.*destination\\s+any.*action\\s+allow', re.I)),
    (5, re.compile('(?:coolify|caprover|dokploy|dokku).*log-end\\s+no', re.I)),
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


@router.get("/network/coolify-caprover-dokploy-dokku-paas-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/coolify-caprover-dokploy-dokku-paas-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/coolify-caprover-dokploy-dokku-paas-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/coolify-caprover-dokploy-dokku-paas-fw-sec/audit")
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
