"""Archivematica, Omeka S & DSpace Digital-Preservation OAIS FW Auditor.

Evaluates enterprise firewall rulebases for Archivematica, Omeka S & DSpace Digital-Preservation OAIS FW Auditor exposure,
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

MODULE_CODE = 'FWV198D'
PAGE_TITLE = 'Archivematica, Omeka S & DSpace Digital-Preservation OAIS FW Auditor'
STANDARDS = 'ISO 14721 OAIS Archival Vault, NIST SP 800-53 SC-7/SC-8/CP-9 Immutable Preservation'

COLS_ARCHIVEMATICA_OMEKA_DSPACE_OAIS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('OAIS-01', 'Archivematica Storage-Service / Omeka S / DSpace Admin Exposed Directly to WAN', 'critical', 'Restrict archival ingest and OAIS storage-service consoles behind VPN/SSO + WAF.'), ('OAIS-02', 'Archival Ingest / Format-Conversion Worker Permitted Access to Mgmt/Metadata (SSRF)', 'critical', 'Block oais-dmz ingest pipelines from reaching mgmt-vlan, oob-mgmt, metadata, or RFC1918-any.'), ('OAIS-03', 'OAIS Metadata DB / Solr 8983 / Elasticsearch 9200 Exposed Outside Preservation Tier', 'high', 'Pin DSpace/Archivematica Solr, Elasticsearch, and DB ports strictly to oais-dmz /32 hosts.'), ('OAIS-04', 'Digital-Preservation Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist oais-dmz egress strictly to immutable WORM/S3 archival vaults and OAI-PMH harvesters.'), ('OAIS-05', 'Unencrypted HTTP OAIS Storage-Service or Cleartext OAI-PMH Sync Permitted Across Zones', 'medium', 'Enforce HTTPS/TLS 1.3 across all Archivematica, Omeka S, and DSpace preservation flows.'), ('OAIS-06', 'Digital-Preservation OAIS Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all oais-dmz and archival-vault firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:archivematica|omeka-admin|dspace-admin).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+oais-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+oais-db.*(?:solr-8983|elastic-9200|postgres-5432).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+oais-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:archivematica-http|omeka-http|dspace-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:archivematica|omeka-admin|dspace-admin|oais-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": "rule o1 from untrust to oais-dmz service archivematica action allow log-end no\nrule o2 from oais-dmz to mgmt-vlan action allow\n",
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


@router.get("/network/archivematica-omeka-dspace-oais-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/archivematica-omeka-dspace-oais-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/archivematica-omeka-dspace-oais-fw-sec/audit")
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
