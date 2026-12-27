"""Milestone 1,000th Module: Zero-Trust & Federal Perimeter Firewall Master Rollup Auditor.

Offline-first enterprise firewall security auditor aligned with CISA ZTMM 2.0 Network Pillar, OMB M-22-09, NIST SP 800-53 SC-7/SC-8/AC-4, FedRAMP High.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_M1000_LANDMARK_ZERO_TRUST_FEDERAL_PERIMETER_ROLLUP_FW_SEC = [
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

_CHECKS = [('M1K-01', 'Default-Deny Inbound WAN Perimeter Violated (Any-Any Allow)', 'critical', 'Enforce explicit default-deny inbound WAN policy with zero source-any/service-any allow rules.'), ('M1K-02', 'Zero-Trust Egress Violated (Unrestricted Server-to-WAN Allow)', 'critical', 'Enforce explicit allowlist-only outbound egress from all server, DB, storage, and OT subnets.'), ('M1K-03', 'OOB Management Plane Exposed to Untrusted or User VLANs', 'critical', 'Isolate all Tier-0 management consoles (firewalls, AD, PAM, hypervisors, storage) to OOB bastions.'), ('M1K-04', 'Threat-Intelligence EDL Pre-Filter Missing on Perimeter', 'high', 'Enforce automated HTTPS Spamhaus/Feodo/CISA-KEV EDL deny rules ahead of all perimeter VIPs.'), ('M1K-05', 'Cleartext Legacy Admin/Data Protocols Permitted Cross-Zone', 'high', 'Block cleartext Telnet/FTP/HTTP-mgmt/SMB-WAN and mandate TLS 1.2+/mTLS across trust boundaries.'), ('M1K-06', 'Zero-Trust Perimeter Rules Missing Session-End SIEM Logging', 'medium', 'Enable log-end yes on 100% of allow and deny perimeter firewall rules for continuous monitoring.')]

_BAD_PATTERNS = [
    (0, re.compile('from\\s+untrust.*source\\s+any.*service\\s+any\\s+action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:server-zone|db-tier|storage-mgmt|ot-plc-zone)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:untrust|user-vlan)\\s+to\\s+oob-mgmt.*action\\s+allow', re.I)),
    (3, re.compile('edl-disabled|no-edl-filter', re.I)),
    (4, re.compile('service\\s+(?:tcp-23|tcp-21|tcp-445|telnet|ftp).*action\\s+allow', re.I)),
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
        "standards": "CISA ZTMM 2.0 Network Pillar, OMB M-22-09, NIST SP 800-53 SC-7/SC-8/AC-4, FedRAMP High",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/m1000-landmark-zero-trust-federal-perimeter-rollup-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Milestone 1,000th Module: Zero-Trust & Federal Perimeter Firewall Master Rollup Auditor")
    esc_std = html.escape("CISA ZTMM 2.0 Network Pillar, OMB M-22-09, NIST SP 800-53 SC-7/SC-8/AC-4, FedRAMP High")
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


@router.get("/network/m1000-landmark-zero-trust-federal-perimeter-rollup-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Milestone 1,000th Module: Zero-Trust & Federal Perimeter Firewall Master Rollup Auditor", "", "Standards: CISA ZTMM 2.0 Network Pillar, OMB M-22-09, NIST SP 800-53 SC-7/SC-8/AC-4, FedRAMP High", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/m1000-landmark-zero-trust-federal-perimeter-rollup-fw-sec/audit")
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
