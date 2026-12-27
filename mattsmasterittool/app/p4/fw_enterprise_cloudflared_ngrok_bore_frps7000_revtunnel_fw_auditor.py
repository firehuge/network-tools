"""Cloudflared, Ngrok, Bore & FRP (frps 7000) Reverse-Tunnel Shadow-Ingress FW Auditor.

Evaluates enterprise firewall rulebases for Cloudflared, Ngrok, Bore & FRP (frps 7000) Reverse-Tunnel Shadow-Ingress FW Auditor exposure,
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

MODULE_CODE = "FWV179C"
PAGE_TITLE = "Cloudflared, Ngrok, Bore & FRP (frps 7000) Reverse-Tunnel Shadow-Ingress FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-7/AC-4, MITRE ATT&CK T1572 Protocol Tunneling, CISA ZTMM 2.0"

COLS_CLOUDFLARED_NGROK_BORE_FRPS7000_REVTUNNEL_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('RTUN-01', 'Unauthorized Ngrok / Bore Reverse-Tunnel Egress Permitted from Server Zones', 'critical', 'Block ngrok.com, tunnel.ngrok.com, and bore.pub egress from server, DB, and user VLANs.'), ('RTUN-02', 'Unmanaged Cloudflared QUIC/HTTP2 Tunnel TCP/UDP 7844 Permitted Broadly', 'critical', 'Allow TCP/UDP 7844 to Cloudflare Argo endpoints ONLY from approved DMZ connector hosts.'), ('RTUN-03', 'FRP Server Control Port TCP 7000 / Dashboard 7500 Exposed to WAN', 'critical', 'Block WAN exposure of frps 7000/7500 and disallow unauthorized FRP reverse-proxy binaries.'), ('RTUN-04', 'Approved Cloudflared Connector DMZ Host Permitted Any-Any Internal Access', 'high', 'Scope cloudflared connector ingress strictly to explicitly published internal app /32s and ports.'), ('RTUN-05', 'Reverse-Tunnel Egress Rules Missing SSL-Decryption / App-ID Enforcement', 'medium', 'Apply App-ID and TLS SNI inspection on outbound 443/7844 to catch shadow reverse tunnels.'), ('RTUN-06', 'Reverse-Tunnel Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all reverse-tunnel allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('from\\s+(?:server-zone|app-tier|db-tier|user-vlan).*to\\s+untrust.*(?:ngrok|bore).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:any|server-zone|user-vlan)\\s+to\\s+untrust.*(?:cloudflared|tcp-7844|udp-7844).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:frps|tcp-7000|tcp-7500).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:cloudflared-dmz|tunnel-dmz)\\s+to\\s+(?:trust|internal|any).*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:cloudflared|ngrok|frps).*ssl-decrypt\\s+no', re.I)),
    (5, re.compile('(?:cloudflared|ngrok|bore|frps).*log-end\\s+no', re.I)),
]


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
                    "id": cid,
                    "title": title,
                    "severity": sev,
                    "evidence": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    score = max(0, int(round(((total - failed) / total) * 100))) if total else 100
    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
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


@router.get("/network/cloudflared-ngrok-bore-frps7000-revtunnel-fw-sec", response_class=HTMLResponse)
async def page(request: Request) -> HTMLResponse:
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(c[0])}</th>"
        f"<td>{html.escape(c[1])}</td>"
        f"<td>{html.escape(c[2])}</td>"
        f"<td>{html.escape(c[3])}</td></tr>"
        for c in _CHECKS
    )
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/cloudflared-ngrok-bore-frps7000-revtunnel-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/cloudflared-ngrok-bore-frps7000-revtunnel-fw-sec/export.md", response_class=PlainTextResponse)
async def export_md() -> PlainTextResponse:
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, title, sev, _rem in _CHECKS:
        lines.append(f"| {cid} | {title} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/cloudflared-ngrok-bore-frps7000-revtunnel-fw-sec/audit")
async def audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)
