"""Pritunl, OpenVPN Access Server 943 & SoftEther VPN-Admin Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-77 Rev. 1, CISA VPN Hardening Guidance, NIST SP 800-53 SC-7/AC-17.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PRITUNL_OPENVPN_AS943_SOFTETHER_VPN_ADMIN_FW_SEC = [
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

_CHECKS = [('VPNA-01', 'OpenVPN Access Server Admin UI TCP 943 Exposed to Untrusted WAN', 'critical', 'Separate OpenVPN AS Admin UI (943) from client VPN data plane and restrict 943 strictly to OOB.'), ('VPNA-02', 'Pritunl Management Console Exposed to WAN Without OOB Allowlist', 'critical', 'Restrict Pritunl web admin console exclusively to OOB network-admin subnets with MFA.'), ('VPNA-03', 'SoftEther VPN Management TCP 5555 Exposed Broadly', 'critical', 'Restrict SoftEther TCP 5555 administration strictly to OOB bastions; block WAN/user access.'), ('VPNA-04', 'VPN Client Pool Permitted Any-Any Internal Lateral Movement', 'high', 'Replace any-any VPN client pool rules with per-role least-privilege application allowlists.'), ('VPNA-05', 'VPN Gateway Permitted Direct Cleartext Database/AD Backhaul', 'high', 'Require LDAPS/RADIUS-RadSec TLS for VPN authentication backends.'), ('VPNA-06', 'VPN-Admin Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all VPN admin and client-pool firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*tcp-943.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*pritunl-admin.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*5555.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+vpn-pool.*destination\\s+any\\s+service\\s+any\\s+action\\s+allow', re.I)),
    (4, re.compile('from\\s+vpn-gw.*service\\s+tcp-389\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-77 Rev. 1, CISA VPN Hardening Guidance, NIST SP 800-53 SC-7/AC-17",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/pritunl-openvpn-as943-softether-vpn-admin-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Pritunl, OpenVPN Access Server 943 & SoftEther VPN-Admin Firewall Auditor")
    esc_std = html.escape("NIST SP 800-77 Rev. 1, CISA VPN Hardening Guidance, NIST SP 800-53 SC-7/AC-17")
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


@router.get("/network/pritunl-openvpn-as943-softether-vpn-admin-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Pritunl, OpenVPN Access Server 943 & SoftEther VPN-Admin Firewall Auditor", "", "Standards: NIST SP 800-77 Rev. 1, CISA VPN Hardening Guidance, NIST SP 800-53 SC-7/AC-17", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/pritunl-openvpn-as943-softether-vpn-admin-fw-sec/audit")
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
