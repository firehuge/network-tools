"""Zitadel, Ory Hydra 4445, Ory Kratos & Casdoor OIDC-Proxy Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-63B, OAuth 2.1, NIST SP 800-53 IA-2/SC-7.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ZITADEL_ORY_HYDRA_KRATOS_CASDOOR_OIDC_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('OIDC-01', 'Ory Hydra Admin API TCP 4445 Exposed to Untrusted WAN or User VLAN', 'critical', 'Never expose Ory Hydra Admin TCP 4445 outside internal auth-service /32 callers; public traffic uses 4444 only.'), ('OIDC-02', 'Ory Kratos Admin API TCP 4434 Exposed Broadly', 'critical', 'Restrict Ory Kratos Admin TCP 4434 strictly to internal identity-orchestration services over mTLS.'), ('OIDC-03', 'Zitadel Management / Casdoor Admin Console Exposed Without OOB/SSO', 'critical', 'Restrict Zitadel and Casdoor admin planes to OOB management subnets behind WAF/MFA.'), ('OIDC-04', 'OIDC Identity Tier Permitted Unrestricted Outbound WAN Egress', 'high', 'Limit OIDC server egress strictly to configured upstream IdP/JWKS/SMTP endpoints.'), ('OIDC-05', 'Unencrypted Cleartext OIDC/gRPC Token Traffic Permitted Cross-Zone', 'high', 'Enforce TLS 1.2+/mTLS on all cross-zone Zitadel/Hydra/Kratos token and introspection flows.'), ('OIDC-06', 'OIDC Identity Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all OIDC public and admin firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*4445.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*4434.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:zitadel-admin|casdoor-admin).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+oidc-zone\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:4444|8080)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "NIST SP 800-63B, OAuth 2.1, NIST SP 800-53 IA-2/SC-7",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/zitadel-ory-hydra-kratos-casdoor-oidc-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Zitadel, Ory Hydra 4445, Ory Kratos & Casdoor OIDC-Proxy Firewall Auditor")
    esc_std = html.escape("NIST SP 800-63B, OAuth 2.1, NIST SP 800-53 IA-2/SC-7")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/zitadel-ory-hydra-kratos-casdoor-oidc-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Zitadel, Ory Hydra 4445, Ory Kratos & Casdoor OIDC-Proxy Firewall Auditor", "", "Standards: NIST SP 800-63B, OAuth 2.1, NIST SP 800-53 IA-2/SC-7", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/zitadel-ory-hydra-kratos-casdoor-oidc-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
