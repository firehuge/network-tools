"""Authelia 9091, Authentik 9000, Zitadel & Ory-Kratos Identity-Proxy FW Auditor.

Evaluates enterprise firewall rulebases for Authelia 9091, Authentik 9000, Zitadel & Ory-Kratos Identity-Proxy FW Auditor exposure,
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

MODULE_CODE = "FWV179D"
PAGE_TITLE = "Authelia 9091, Authentik 9000, Zitadel & Ory-Kratos Identity-Proxy FW Auditor"
STANDARDS = "NIST SP 800-63B Digital Identity, NIST SP 800-53 IA-2/SC-7/SC-8, CISA ZTMM 2.0"

COLS_AUTHELIA9091_AUTHENTIK9000_ZITADEL_KRATOS_IDP_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('IDPX-01', 'Ory Kratos Admin API TCP 4434 Exposed to Untrusted WAN or User VLANs', 'critical', 'Block WAN and user-VLAN access to Ory Kratos Admin API 4434; restrict strictly to OOB/IAM backend.'), ('IDPX-02', 'Authelia 9091 / Authentik 9000 / Zitadel 8080 Bypassed Direct Without Reverse Proxy', 'critical', 'Force all external auth traffic through hardened WAF/TLS edge proxy; block direct WAN to 9091/9000/8080.'), ('IDPX-03', 'Identity-Proxy Backend LDAP/AD Port TCP 389 Permitted in Cleartext', 'critical', 'Block plaintext LDAP 389 from IdP nodes; enforce LDAPS TCP 636 or StartTLS with cert validation.'), ('IDPX-04', 'Identity-Provider Nodes Permitted Unrestricted Outbound Internet Egress', 'high', 'Constrain IdP outbound egress strictly to approved SMTP/SMS/WebAuthn/upstream-OIDC FQDNs.'), ('IDPX-05', 'IdP Session-Store (Redis/PostgreSQL) Reachable Outside Identity Subnet', 'high', 'Restrict IdP session-store and credential DB access strictly to IdP server /32 host IPs.'), ('IDPX-06', 'Identity-Proxy Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all identity-proxy allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:kratos-admin|tcp-4434).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:authelia|authentik|zitadel|tcp-9091|tcp-9000).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:idp-tier|authelia|authentik).*(?:tcp-389|ldap-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:idp-tier|sso-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:any|app-tier|user-vlan)\\s+to\\s+idp-db.*action\\s+allow', re.I)),
    (5, re.compile('(?:authelia|authentik|zitadel|kratos).*log-end\\s+no', re.I)),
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


@router.get("/network/authelia9091-authentik9000-zitadel-kratos-idp-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/authelia9091-authentik9000-zitadel-kratos-idp-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/authelia9091-authentik9000-zitadel-kratos-idp-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/authelia9091-authentik9000-zitadel-kratos-idp-fw-sec/audit")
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
