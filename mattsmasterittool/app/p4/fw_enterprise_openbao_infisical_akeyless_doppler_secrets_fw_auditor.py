"""OpenBao 8200, Infisical, Akeyless-Gateway & Doppler Secrets FW Auditor.

Evaluates enterprise firewall rulebases for OpenBao 8200, Infisical, Akeyless-Gateway & Doppler Secrets FW Auditor exposure,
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

MODULE_CODE = "FWV178D"
PAGE_TITLE = "OpenBao 8200, Infisical, Akeyless-Gateway & Doppler Secrets FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SC-12/SC-28, FIPS 140-3 Key Management, PCI-DSS Req 3.5"

COLS_OPENBAO_INFISICAL_AKEYLESS_DOPPLER_SECRETS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('SECR-01', 'OpenBao 8200 / Infisical / Akeyless-Gateway API Exposed to Untrusted WAN', 'critical', 'Block direct WAN access to OpenBao 8200, Infisical, and Akeyless gateways; require internal mTLS.'), ('SECR-02', 'OpenBao Raft Cluster-Replication Port TCP 8201 Exposed Outside Secrets VLAN', 'critical', 'Restrict OpenBao cluster-replication TCP 8201 strictly to peer cluster node /32 IPs.'), ('SECR-03', 'Secrets-Engine Nodes Permitted Unrestricted Outbound Internet Egress', 'critical', 'Deny arbitrary outbound internet from secrets nodes; allowlist only KMS/HSM auto-unseal endpoints.'), ('SECR-04', 'Cleartext Non-TLS Secret Retrieval Permitted Cross-Zone', 'high', 'Block plaintext HTTP secret fetches across trust zones; enforce TLS 1.2+ with client auth.'), ('SECR-05', 'Secrets-Sync Agent / Doppler CLI Egress Missing FQDN Allowlist', 'medium', 'Pin secrets-sync outbound egress strictly to verified SaaS secrets API FQDNs with TLS inspection policy.'), ('SECR-06', 'Secrets-Engine Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all secrets-engine allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:openbao|infisical|akeyless|tcp-8200).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|app-tier|user-vlan)|source\\s+any).*(?:tcp-8201|openbao-cluster).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:secrets-tier|openbao-cluster)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('(?:openbao-http|infisical-plain|doppler-plain).*action\\s+allow', re.I)),
    (4, re.compile('(?:doppler-sync|akeyless-sync).*destination\\s+any.*action\\s+allow', re.I)),
    (5, re.compile('(?:openbao|infisical|akeyless|doppler).*log-end\\s+no', re.I)),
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


@router.get("/network/openbao-infisical-akeyless-doppler-secrets-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/openbao-infisical-akeyless-doppler-secrets-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/openbao-infisical-akeyless-doppler-secrets-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/openbao-infisical-akeyless-doppler-secrets-fw-sec/audit")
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
