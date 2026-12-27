"""Alfresco 8080, Mayan-EDMS, Documenso & Stirling-PDF Document-Mgmt FW Auditor.

Evaluates enterprise firewall rulebases for Alfresco 8080, Mayan-EDMS, Documenso & Stirling-PDF Document-Mgmt FW Auditor exposure,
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

MODULE_CODE = "FWV181B"
PAGE_TITLE = "Alfresco 8080, Mayan-EDMS, Documenso & Stirling-PDF Document-Mgmt FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SC-8/MP-2, SOC 2 CC6.1, OWASP Document-Processing SSRF"

COLS_ALFRESCO8080_MAYAN_DOCUMENSO_STIRLING_DMS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('DMSF-01', 'Alfresco 8080 / Solr 8983 Content-Repo Exposed Direct to Untrusted WAN', 'critical', 'Block direct WAN access to Alfresco 8080 and Solr 8983; isolate Solr inside the DMS VLAN.'), ('DMSF-02', 'Stirling-PDF / Mayan-EDMS Document Converters Permitted Unrestricted WAN Egress', 'critical', 'Deny outbound internet egress from PDF/OCR converter containers to stop SSRF/XXE exfiltration.'), ('DMSF-03', 'Documenso E-Signature Signing-Key / Database Tier Exposed Beyond App Host', 'critical', 'Restrict Documenso DB and HSM/signing-key services strictly to Documenso app /32 IPs.'), ('DMSF-04', 'Cleartext HTTP / CMIS Traffic Permitted to Document-Management Tier', 'high', 'Block plaintext HTTP/CMIS across zones; enforce HTTPS TLS 1.2+ with WAF upload inspection.'), ('DMSF-05', 'DMS Upload Ingress Missing Malware/File-Blocking Security Profile', 'medium', 'Attach antivirus/file-blocking profiles on all external and internal DMS ingress rules.'), ('DMSF-06', 'Document-Management Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all document-management allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:alfresco|solr-8983|tcp-8080).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:stirling-pdf|mayan-edms|dms-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:any|user-vlan|untrust)\\s+to\\s+documenso-db.*action\\s+allow', re.I)),
    (3, re.compile('(?:alfresco-http|mayan-http|documenso-http).*action\\s+allow', re.I)),
    (4, re.compile('(?:alfresco|mayan|documenso|stirling).*file-blocking\\s+none', re.I)),
    (5, re.compile('(?:alfresco|mayan|documenso|stirling).*log-end\\s+no', re.I)),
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


@router.get("/network/alfresco8080-mayan-documenso-stirling-dms-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/alfresco8080-mayan-documenso-stirling-dms-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/alfresco8080-mayan-documenso-stirling-dms-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/alfresco8080-mayan-documenso-stirling-dms-fw-sec/audit")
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
