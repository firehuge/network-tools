"""Nebula 4242, Headscale, NetBird & OpenZiti Zero-Trust Overlay Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-207 Zero Trust Architecture, CISA ZTMM 2.0, NIST SP 800-53 SC-7.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NEBULA4242_HEADSCALE_NETBIRD_OPENZITI_ZT_OVERLAY_FW_SEC = [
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

_CHECKS = [('ZTOV-01', 'Nebula Lighthouse UDP 4242 Exposed Without Peer/Geo Scoping', 'high', 'Scope Nebula Lighthouse UDP 4242 to approved edge regions with short-lived PKI host certificates.'), ('ZTOV-02', 'Headscale / NetBird Control-Plane Admin API Exposed to WAN', 'critical', 'Separate Headscale/NetBird admin APIs from client registration and restrict admin routes to OOB.'), ('ZTOV-03', 'OpenZiti Controller Management TCP 1280 Exposed Broadly', 'critical', 'Restrict OpenZiti Controller 1280 management plane exclusively to OOB admin bastions over mTLS.'), ('ZTOV-04', 'Unmanaged Shadow Overlay Tunnels Permitted from Server/DB Zones', 'critical', 'Block unauthorized Nebula/Headscale/NetBird overlay UDP/TCP egress from server and DB subnets.'), ('ZTOV-05', 'Overlay Exit-Node / Subnet-Router Permitted Any-Any Internal Transit', 'high', 'Enforce strict least-privilege firewall rules behind overlay subnet-routers; block any-any transit.'), ('ZTOV-06', 'Zero-Trust Overlay Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all overlay gateway allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('from\\s+untrust.*4242.*source\\s+any.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:headscale-admin|netbird-admin).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*1280.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:server-zone|db-tier)\\s+to\\s+untrust.*(?:4242|headscale|netbird).*action\\s+allow', re.I)),
    (4, re.compile('from\\s+overlay-exit.*destination\\s+any\\s+service\\s+any\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-207 Zero Trust Architecture, CISA ZTMM 2.0, NIST SP 800-53 SC-7",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/nebula4242-headscale-netbird-openziti-zt-overlay-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Nebula 4242, Headscale, NetBird & OpenZiti Zero-Trust Overlay Firewall Auditor")
    esc_std = html.escape("NIST SP 800-207 Zero Trust Architecture, CISA ZTMM 2.0, NIST SP 800-53 SC-7")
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


@router.get("/network/nebula4242-headscale-netbird-openziti-zt-overlay-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Nebula 4242, Headscale, NetBird & OpenZiti Zero-Trust Overlay Firewall Auditor", "", "Standards: NIST SP 800-207 Zero Trust Architecture, CISA ZTMM 2.0, NIST SP 800-53 SC-7", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/nebula4242-headscale-netbird-openziti-zt-overlay-fw-sec/audit")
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
