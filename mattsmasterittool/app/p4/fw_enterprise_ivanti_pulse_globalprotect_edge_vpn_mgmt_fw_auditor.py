"""Ivanti Connect Secure, GlobalProtect & Edge-VPN Management Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with CISA ED 24-01/24-02, NIST SP 800-53 SC-7/CM-7/AC-17, NSA Edge-Device Hardening.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IVANTI_PULSE_GLOBALPROTECT_EDGE_VPN_MGMT_FW_SEC = [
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

_CHECKS = [('VPNM-01', 'Edge-VPN Admin Console Exposed on Untrusted WAN Interface', 'critical', 'Bind Ivanti ICS/EPMM, GlobalProtect, and SSL-VPN management interfaces exclusively to OOB management VLANs.'), ('VPNM-02', 'Edge-VPN Appliance Unrestricted Outbound WAN Egress (CVE-2024-3400)', 'critical', 'Block arbitrary outbound HTTP/HTTPS/DNS egress from edge-VPN gateways; allowlist only vendor signature updates.'), ('VPNM-03', 'VPN DMZ to Internal Active Directory / Tier-0 Direct Allow', 'critical', 'Prevent edge-VPN DMZ appliances from initiating arbitrary SMB/LDAP/Kerberos/WinRM flows to Tier-0 DCs.'), ('VPNM-04', 'SSL-VPN Portal Missing Geo-IP / Threat-Feed EDL Pre-Filter', 'high', 'Apply threat-intelligence EDL deny rules and Geo-IP restrictions ahead of public VPN portal VIPs.'), ('VPNM-05', 'VPN Gateway Syslog / Integrity-Checker Telemetry Unencrypted', 'medium', 'Forward external syslog and ICT telemetry over TLS 6514 to an isolated SIEM collector.'), ('VPNM-06', 'Split-Tunnel / Legacy TLS 1.0-1.1 Permitted on Remote Access VIP', 'high', 'Enforce TLS 1.2/1.3 modern ciphers and disable legacy SSLv3/TLS 1.0-1.1 on VPN portals.')]

_BAD_PATTERNS = [
    (0, re.compile(r"(?:source\s+any|from\s+(?:untrust|any|user-vlan)).*(?:30015|30013|8443|5439|953|8081).*action\s+allow", re.I)),
    (1, re.compile(r"(?:from\s+(?:vpn-dmz|dw-zone|dns-zone|db-tier|etl-zone)\s+to\s+untrust|30101|50000|8081).*action\s+allow", re.I)),
    (2, re.compile(r"(?:50000|corp-ad|untrust.*443|8953).*action\s+allow", re.I)),
    (3, re.compile(r"(?:1025|legacy-sslvpn|etl-direct-inet|dns-egress-any|8053|9153).*action\s+allow", re.I)),
    (4, re.compile(r"(?:service\s+any\s+action\s+allow|destination\s+any\s+service\s+any\s+action\s+allow)", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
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
        "standards": "CISA ED 24-01/24-02, NIST SP 800-53 SC-7/CM-7/AC-17, NSA Edge-Device Hardening",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/ivanti-pulse-globalprotect-edge-vpn-mgmt-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Ivanti Connect Secure, GlobalProtect & Edge-VPN Management Firewall Auditor")
    esc_std = html.escape("CISA ED 24-01/24-02, NIST SP 800-53 SC-7/CM-7/AC-17, NSA Edge-Device Hardening")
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


@router.get("/network/ivanti-pulse-globalprotect-edge-vpn-mgmt-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Ivanti Connect Secure, GlobalProtect & Edge-VPN Management Firewall Auditor", "", "Standards: CISA ED 24-01/24-02, NIST SP 800-53 SC-7/CM-7/AC-17, NSA Edge-Device Hardening", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ivanti-pulse-globalprotect-edge-vpn-mgmt-fw-sec/audit")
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
