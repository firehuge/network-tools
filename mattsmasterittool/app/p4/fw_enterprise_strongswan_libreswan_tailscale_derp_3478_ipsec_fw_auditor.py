"""StrongSwan, Libreswan & Tailscale DERP 3478 IPsec/Relay Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-77 Rev. 1, RFC 7296 (IKEv2), CNSA 2.0.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_STRONGSWAN_LIBRESWAN_TAILSCALE_DERP3478_IPSEC_FW_SEC = [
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

_CHECKS = [('IPSR-01', 'StrongSwan / Libreswan IKE UDP 500/4500 Permitted From Source Any', 'critical', 'Scope site-to-site IKEv2 UDP 500/4500 and ESP strictly to explicit partner gateway /32 IPs.'), ('IPSR-02', 'Legacy IKEv1 Aggressive Mode or Weak DH/SHA1 Cipher Permitted', 'critical', 'Disable IKEv1; mandate IKEv2 with AES-256-GCM and DH Group 19/20/21.'), ('IPSR-03', 'StrongSwan VICI / Swanctl or Libreswan Control Port Exposed Remotely', 'critical', 'Bind VICI/whack exclusively to local UNIX sockets; never expose IPsec control sockets over TCP.'), ('IPSR-04', 'Self-Hosted Tailscale DERP Relay Permitted Arbitrary Internal LAN Pivot', 'high', 'Isolate DERP relay hosts in a dedicated DMZ with zero inbound access to internal corp VLANs.'), ('IPSR-05', 'Unencrypted GRE/IP-in-IP Permitted Without Mandatory ESP Transport', 'high', 'Require IPsec ESP encapsulation on all GRE/IPIP site-to-site tunnels.'), ('IPSR-06', 'IPsec / DERP Relay Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all IKEv2, ESP, and DERP relay firewall policies.')]

_BAD_PATTERNS = [
    (0, re.compile(r'source\s+any.*(?:udp-500|udp-4500).*action\s+allow', re.I)),
    (1, re.compile('ikev1|aggressive-mode|dh-group-2\\b|sha1-hmac', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:vici|tcp-4502).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+derp-dmz\\s+to\\s+corp-lan.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+gre-plain\\b.*action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-77 Rev. 1, RFC 7296 (IKEv2), CNSA 2.0",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/strongswan-libreswan-tailscale-derp3478-ipsec-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("StrongSwan, Libreswan & Tailscale DERP 3478 IPsec/Relay Firewall Auditor")
    esc_std = html.escape("NIST SP 800-77 Rev. 1, RFC 7296 (IKEv2), CNSA 2.0")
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


@router.get("/network/strongswan-libreswan-tailscale-derp3478-ipsec-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# StrongSwan, Libreswan & Tailscale DERP 3478 IPsec/Relay Firewall Auditor", "", "Standards: NIST SP 800-77 Rev. 1, RFC 7296 (IKEv2), CNSA 2.0", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/strongswan-libreswan-tailscale-derp3478-ipsec-fw-sec/audit")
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
