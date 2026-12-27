"""Meilisearch 7700, Typesense 8108 & Vespa 8080 Search-Engine Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AC-4, OWASP API Security Top 10.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MEILISEARCH7700_TYPESENSE8108_VESPA_SEARCH_FW_SEC = [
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

_CHECKS = [('SRCH-01', 'Meilisearch HTTP TCP 7700 Exposed Directly to Untrusted WAN', 'critical', 'Place Meilisearch 7700 behind an authenticated TLS reverse proxy; block direct WAN/user access.'), ('SRCH-02', 'Typesense Peering TCP 8107 / API 8108 Exposed Broadly', 'critical', 'Isolate Typesense Raft peering TCP 8107 to cluster nodes and scope 8108 strictly to app-tier readers.'), ('SRCH-03', 'Vespa Config-Server TCP 19071 / Slobrok 19099 Exposed Cross-Zone', 'critical', 'Restrict Vespa 19071/19099 strictly to internal deployment pipelines and cluster peers.'), ('SRCH-04', 'Search-Engine Nodes Permitted Unrestricted Outbound WAN Egress', 'high', 'Deny arbitrary outbound internet egress from search-index storage nodes.'), ('SRCH-05', 'Unencrypted Cleartext Search API Traffic Permitted Cross-Zone', 'medium', 'Enforce TLS 1.2+ on all cross-zone Meilisearch, Typesense, and Vespa API flows.'), ('SRCH-06', 'Search-Engine Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all search-engine allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*7700.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8107|8108).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:19071|19099).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+search-zone\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:7700|8108)(?!-tls)\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SC-8/AC-4, OWASP API Security Top 10",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/meilisearch7700-typesense8108-vespa-search-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Meilisearch 7700, Typesense 8108 & Vespa 8080 Search-Engine Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AC-4, OWASP API Security Top 10")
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


@router.get("/network/meilisearch7700-typesense8108-vespa-search-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Meilisearch 7700, Typesense 8108 & Vespa 8080 Search-Engine Firewall Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AC-4, OWASP API Security Top 10", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/meilisearch7700-typesense8108-vespa-search-fw-sec/audit")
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
