"""Cloudflared 7844, ZeroTier 9993, Ngrok & Chisel Shadow-Tunnel Egress FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7(5)/SI-4, CISA Zero-Trust Egress, MITRE ATT&CK T1572.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CLOUDFLARED7844_ZEROTIER9993_NGROK_SHADOW_TUNNEL_FW_SEC = [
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

_CHECKS = [('SHDW-01', 'Unapproved cloudflared TCP/UDP 7844 Outbound Egress Permitted', 'critical', 'Block TCP/UDP 7844 and *.trycloudflare.com globally except from explicitly registered edge connector hosts.'), ('SHDW-02', 'ZeroTier Overlay UDP 9993 Permitted From Corporate/Server VLANs', 'critical', 'Deny UDP 9993 outbound on corporate and server egress policies to prevent unmanaged P2P mesh bypass.'), ('SHDW-03', 'Ngrok / Serveo / Bore Reverse-Tunnel Domains Not Blocked', 'critical', 'Block *.ngrok.io, *.ngrok-free.app, and *.bore.pub at TLS-inspecting egress firewall/SWG.'), ('SHDW-04', 'Server/DC Subnets Permitted Unrestricted Outbound TCP 443/QUIC', 'high', 'Block QUIC UDP 443 and unrestricted HTTPS egress from server tiers to stop Chisel/Ligolo-ng tunneling.'), ('SHDW-05', 'Outbound SSH TCP 22 Permitted From User/Server VLANs to WAN', 'high', 'Deny outbound TCP 22 to untrusted WAN to prevent SSH -R/-D reverse SOCKS tunnels.'), ('SHDW-06', 'Shadow-Tunnel Deny/Allow Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all egress tunnel-control firewall rules for SOC alerting.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:7844|trycloudflare).*action\\s+allow', re.I)),
    (1, re.compile('9993.*action\\s+allow', re.I)),
    (2, re.compile('(?:ngrok|bore\\.pub|serveo).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:server-zone|corp-lan)\\s+to\\s+untrust.*(?:udp-443|service\\s+any).*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:server-zone|corp-lan)\\s+to\\s+untrust.*tcp-22.*action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7(5)/SI-4, CISA Zero-Trust Egress, MITRE ATT&CK T1572",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/cloudflared7844-zerotier9993-ngrok-shadow-tunnel-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Cloudflared 7844, ZeroTier 9993, Ngrok & Chisel Shadow-Tunnel Egress FW Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7(5)/SI-4, CISA Zero-Trust Egress, MITRE ATT&CK T1572")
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


@router.get("/network/cloudflared7844-zerotier9993-ngrok-shadow-tunnel-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Cloudflared 7844, ZeroTier 9993, Ngrok & Chisel Shadow-Tunnel Egress FW Auditor", "", "Standards: NIST SP 800-53 SC-7(5)/SI-4, CISA Zero-Trust Egress, MITRE ATT&CK T1572", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/cloudflared7844-zerotier9993-ngrok-shadow-tunnel-fw-sec/audit")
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
