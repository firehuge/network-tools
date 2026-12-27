"""PingFederate 9031, ForgeRock AM & Authentik Enterprise-IAM Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-63B, NIST SP 800-53 IA-2/SC-7/AC-4, CISA ZTMM Identity Pillar.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PINGFED9031_FORGEROCK_AUTHENTIK_IAM_FW_SEC = [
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

_CHECKS = [('IAMF-01', 'PingFederate Admin Console TCP 9999 Exposed to Untrusted WAN', 'critical', 'Separate PingFederate Admin 9999 from Runtime 9031 and restrict 9999 exclusively to OOB IAM bastions.'), ('IAMF-02', 'ForgeRock AM / Authentik Admin Routes Exposed Without OOB Allowlist', 'critical', 'Block external WAN access to /am/XUI/admin and Authentik admin consoles; require OOB admin subnet.'), ('IAMF-03', 'IdP Cluster Replication Ports Exposed Outside Identity Peers', 'critical', 'Restrict PingFederate 7600/7700 and ForgeRock CTS replication strictly to IdP cluster peer /32 IPs.'), ('IAMF-04', 'IdP Runtime Nodes Permitted Unrestricted Outbound WAN Egress', 'high', 'Pin IdP outbound HTTPS strictly to approved MFA/directory federation endpoints; deny arbitrary WAN.'), ('IAMF-05', 'Unencrypted Cleartext LDAP/SAML Backend Traffic from IdP', 'high', 'Enforce LDAPS 636 / TLS 1.2+ for all IdP-to-directory and SAML/OIDC backend traffic.'), ('IAMF-06', 'Enterprise-IAM Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all Tier-0 identity firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*9999.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:forgerock-admin|authentik-admin).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:7600|7700).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+idp-zone\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+idp-zone.*service\\s+tcp-389\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-63B, NIST SP 800-53 IA-2/SC-7/AC-4, CISA ZTMM Identity Pillar",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/pingfed9031-forgerock-authentik-iam-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("PingFederate 9031, ForgeRock AM & Authentik Enterprise-IAM Firewall Auditor")
    esc_std = html.escape("NIST SP 800-63B, NIST SP 800-53 IA-2/SC-7/AC-4, CISA ZTMM Identity Pillar")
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


@router.get("/network/pingfed9031-forgerock-authentik-iam-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# PingFederate 9031, ForgeRock AM & Authentik Enterprise-IAM Firewall Auditor", "", "Standards: NIST SP 800-63B, NIST SP 800-53 IA-2/SC-7/AC-4, CISA ZTMM Identity Pillar", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/pingfed9031-forgerock-authentik-iam-fw-sec/audit")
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
