"""Odoo 8069, ERPNext-Frappe, Dolibarr & SuiteCRM Enterprise ERP/CRM FW Auditor.

Evaluates enterprise firewall rulebases for Odoo 8069, ERPNext-Frappe, Dolibarr & SuiteCRM Enterprise ERP/CRM FW Auditor exposure,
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

MODULE_CODE = "FWV181C"
PAGE_TITLE = "Odoo 8069, ERPNext-Frappe, Dolibarr & SuiteCRM Enterprise ERP/CRM FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/AC-4, SOX ITGC Network Segmentation, PCI-DSS Req 1.3"

COLS_ODOO8069_ERPNEXT_DOLIBARR_SUITECRM_ERP_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('ERPF-01', 'Odoo XML-RPC 8069 / Longpolling 8072 Exposed Direct to Untrusted WAN', 'critical', 'Block direct WAN access to Odoo 8069/8072; front with WAF/SSO proxy and disable /web/database/manager externally.'), ('ERPF-02', 'ERPNext-Frappe / Dolibarr / SuiteCRM Admin Backend Exposed Without WAF', 'critical', 'Enforce WAF/IPS inspection and OOB/SSO scoping on ERPNext, Dolibarr, and SuiteCRM admin routes.'), ('ERPF-03', 'ERP Financial Database (PostgreSQL/MariaDB) Reachable from User VLANs', 'critical', 'Isolate ERP/CRM databases strictly to ERP app-server /32 IPs over TLS; block all user VLANs.'), ('ERPF-04', 'ERP/CRM Application Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist only approved payment-gateway, tax-API, and EDI/SMTP endpoints from ERP servers.'), ('ERPF-05', 'Cleartext HTTP / Unencrypted XML-RPC Permitted to ERP Tier', 'high', 'Block plaintext HTTP/XML-RPC to ERP servers; require TLS 1.2+ across all trust boundaries.'), ('ERPF-06', 'Enterprise ERP/CRM Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all ERP and CRM allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:odoo|tcp-8069|tcp-8072).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:erpnext|frappe|dolibarr|suitecrm).*waf\\s+none.*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:any|user-vlan|untrust)\\s+to\\s+erp-db.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:erp-tier|odoo-tier|crm-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:odoo-http|erpnext-http|suitecrm-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:odoo|erpnext|dolibarr|suitecrm).*log-end\\s+no', re.I)),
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


@router.get("/network/odoo8069-erpnext-dolibarr-suitecrm-erp-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/odoo8069-erpnext-dolibarr-suitecrm-erp-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/odoo8069-erpnext-dolibarr-suitecrm-erp-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/odoo8069-erpnext-dolibarr-suitecrm-erp-fw-sec/audit")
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
