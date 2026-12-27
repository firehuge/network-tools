"""Panorama 3978, FortiManager 541, Cisco FMC 8305 & SmartCenter 18190 FW-Mgmt Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 CM-7/SC-7/AC-4, NSA Network Infrastructure Security Guide, DISA STIG.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PANORAMA3978_FMG541_FMC8305_FWMGMT_PLANE_FW_SEC = [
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

_CHECKS = [('FWMG-01', 'Palo Alto Panorama TCP 3978 / 28443 Exposed Outside OOB Mgmt', 'critical', 'Restrict Panorama device-management TCP 3978 and collector 28443 strictly to managed firewall OOB IPs.'), ('FWMG-02', 'FortiManager FGFM TCP 541 Exposed to Untrusted or User Subnets', 'critical', 'Restrict FGFM TCP 541 strictly to registered FortiGate management IPs with certificate-based auth.'), ('FWMG-03', 'Cisco FMC sftunnel TCP 8305 Exposed Outside Dedicated Mgmt VLAN', 'critical', 'Isolate FMC-to-FTD sftunnel TCP 8305 onto an OOB management network with host /32 allowlists.'), ('FWMG-04', 'Check Point SmartCenter SIC 18190-18210 Broad Subnet Exposure', 'critical', 'Limit SmartCenter CPMI/SIC ports 18190-18210 exclusively to OOB security-admin jump hosts and gateways.'), ('FWMG-05', 'Firewall-Management Appliance Permitted Unrestricted WAN Egress', 'high', 'Deny arbitrary WAN egress from Panorama/FMG/FMC; allowlist only vendor content/signature update FQDNs.'), ('FWMG-06', 'Firewall-Management Plane Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Tier-0 firewall-management plane allow and deny policies.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:3978|28443).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*tcp-541.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*8305.*action\\s+allow', re.I)),
    (3, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:18190|18210).*action\\s+allow', re.I)),
    (4, re.compile('from\\s+fwmgmt-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 CM-7/SC-7/AC-4, NSA Network Infrastructure Security Guide, DISA STIG",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/panorama3978-fmg541-fmc8305-fwmgmt-plane-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Panorama 3978, FortiManager 541, Cisco FMC 8305 & SmartCenter 18190 FW-Mgmt Auditor")
    esc_std = html.escape("NIST SP 800-53 CM-7/SC-7/AC-4, NSA Network Infrastructure Security Guide, DISA STIG")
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


@router.get("/network/panorama3978-fmg541-fmc8305-fwmgmt-plane-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Panorama 3978, FortiManager 541, Cisco FMC 8305 & SmartCenter 18190 FW-Mgmt Auditor", "", "Standards: NIST SP 800-53 CM-7/SC-7/AC-4, NSA Network Infrastructure Security Guide, DISA STIG", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/panorama3978-fmg541-fmc8305-fwmgmt-plane-fw-sec/audit")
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
