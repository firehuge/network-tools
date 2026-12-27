"""Owncast, PeerTube, AzuraCast & Icecast Broadcast-Streaming FW Auditor.

Evaluates enterprise firewall rulebases for Owncast, PeerTube, AzuraCast & Icecast Broadcast-Streaming FW Auditor exposure,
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

MODULE_CODE = 'FWV190D'
PAGE_TITLE = 'Owncast, PeerTube, AzuraCast & Icecast Broadcast-Streaming FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/SI-4, RTMP/Icecast Studio-Ingest IP Pinning'

COLS_OWNCAST_PEERTUBE_AZURACAST_ICECAST_BROADCAST_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('BCST-01', 'RTMP 1935 / Icecast Source 8000 / AzuraCast DJ Ingest Open to Untrusted Any WAN', 'critical', 'Pin RTMP 1935, RTMPS, and Icecast source-ingest ports strictly to studio/encoder /32 IPs or VPN.'), ('BCST-02', 'PeerTube ActivityPub / Owncast Webhook Permitted Egress to Internal Mgmt/Metadata (SSRF)', 'critical', 'Block broadcast-DMZ federation and webhook fetchers from reaching RFC1918 mgmt and metadata IPs.'), ('BCST-03', 'Owncast / PeerTube / AzuraCast Admin Console Exposed Directly on Raw WAN Port', 'high', 'Isolate broadcast admin panels behind SSO/VPN/WAF proxy separate from public HLS/audio playback.'), ('BCST-04', 'Broadcast-DMZ Permitted Unrestricted Outbound Internet Egress', 'high', 'Scope outbound egress strictly to CDN origin-push, S3 object storage, and approved federation peers.'), ('BCST-05', 'Unencrypted HTTP Admin or Cleartext RTMP Ingest Without RTMPS/VPN Permitted', 'medium', 'Enforce HTTPS TLS 1.2+ for admin/HLS and RTMPS or WireGuard/IPsec tunnel for studio ingest.'), ('BCST-06', 'Broadcast-Streaming Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Owncast/PeerTube/AzuraCast/Icecast firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:rtmp-1935|icecast-8000|azuracast-dj).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+broadcast-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:owncast-admin|peertube-admin|azuracast-admin).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+broadcast-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:owncast-http|peertube-http|rtmp-plain).*action\\s+allow', re.I)),
    (5, re.compile('(?:owncast|peertube|azuracast|icecast|broadcast-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule bc1 from untrust to broadcast-dmz service rtmp-1935 action allow log-end no\nrule bc2 from broadcast-dmz to mgmt-vlan action allow\n',
}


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
                    "check_id": cid,
                    "severity": sev,
                    "title": title,
                    "matched_line": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    weights = {"critical": 25, "high": 15, "medium": 10}
    penalty = sum(weights.get(f["severity"], 10) for f in findings)
    score = max(0, 100 - penalty)
    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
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


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Device**: `{res.get('device')}` | **Score**: `{res.get('score')}/100` | **Status**: `{res.get('status')}`",
        f"- **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (all policy checks passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/owncast-peertube-azuracast-icecast-broadcast-fw-sec", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_SAMPLE_PAYLOAD)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>All checks passed</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Device: <code>{html.escape(sample['device'])}</code> | Score: <strong>{sample['score']}/100</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/owncast-peertube-azuracast-icecast-broadcast-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/owncast-peertube-azuracast-icecast-broadcast-fw-sec/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
