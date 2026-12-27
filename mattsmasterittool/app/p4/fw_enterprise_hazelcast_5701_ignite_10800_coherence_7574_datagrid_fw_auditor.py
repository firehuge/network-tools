"""Hazelcast 5701, Apache Ignite 10800, Coherence 7574 & Valkey Data-Grid FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AC-4, OWASP Deserialization Hardening, PCI-DSS Req 1.3.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HAZELCAST5701_IGNITE10800_COHERENCE7574_DATAGRID_FW_SEC = [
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

_CHECKS = [('GRID-01', 'Hazelcast Cluster TCP 5701-5708 Exposed Outside App/Cluster Tier', 'critical', 'Restrict Hazelcast TCP 5701-5708 strictly to peer cluster nodes and authorized app servers over TLS.'), ('GRID-02', 'Apache Ignite Thin-Client 10800 / Discovery 47500 Exposed Broadly', 'critical', 'Block TCP 10800 and 47500 from user/WAN zones; enforce mTLS and peer-only discovery rules.'), ('GRID-03', 'Oracle Coherence Tangosol TCP/UDP 7574 Exposed Cross-Zone', 'critical', 'Isolate Coherence TCP/UDP 7574 strictly to cluster member host IPs to prevent RCE/cache poisoning.'), ('GRID-04', 'In-Memory Data-Grid Nodes Permitted Direct Outbound Internet', 'high', 'Deny all direct outbound WAN egress from in-memory data-grid subnets.'), ('GRID-05', 'Unencrypted Cleartext Data-Grid Traffic Permitted Across Zones', 'high', 'Require TLS 1.2+ / mTLS on all cross-zone data-grid client and peer traffic.'), ('GRID-06', 'Data-Grid Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all in-memory data-grid allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*5701.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:10800|47500).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*7574.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+grid-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:5701|10800|7574)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SC-8/AC-4, OWASP Deserialization Hardening, PCI-DSS Req 1.3",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/hazelcast5701-ignite10800-coherence7574-datagrid-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Hazelcast 5701, Apache Ignite 10800, Coherence 7574 & Valkey Data-Grid FW Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AC-4, OWASP Deserialization Hardening, PCI-DSS Req 1.3")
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


@router.get("/network/hazelcast5701-ignite10800-coherence7574-datagrid-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Hazelcast 5701, Apache Ignite 10800, Coherence 7574 & Valkey Data-Grid FW Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AC-4, OWASP Deserialization Hardening, PCI-DSS Req 1.3", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/hazelcast5701-ignite10800-coherence7574-datagrid-fw-sec/audit")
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
