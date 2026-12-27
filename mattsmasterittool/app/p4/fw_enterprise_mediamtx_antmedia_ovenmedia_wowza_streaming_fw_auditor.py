"""MediaMTX, Ant-Media, OvenMediaEngine & Wowza Live-Streaming FW Auditor.

Evaluates enterprise firewall rulebases for MediaMTX, Ant-Media, OvenMediaEngine & Wowza Live-Streaming FW Auditor exposure,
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

MODULE_CODE = 'FWV183B'
PAGE_TITLE = 'MediaMTX, Ant-Media, OvenMediaEngine & Wowza Live-Streaming FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/AC-4, RFC 7826 RTSP 2.0, WebRTC DTLS-SRTP'

COLS_MEDIAMTX_ANTMEDIA_OVENMEDIA_WOWZA_STREAMING_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('STRM-01', 'MediaMTX Control API 9997 / Wowza Engine Manager 8088 Exposed to WAN', 'critical', 'Block WAN access to MediaMTX API 9997, Wowza 8088/8087, and Ant-Media 5080; restrict to admin jump VLAN.'), ('STRM-02', 'Unauthenticated RTSP 554/8554 or RTMP 1935 Ingest Allowed from Any Source', 'critical', 'Restrict RTSP/RTMP publish ports to encoder /32 IPs and require RTSPS/RTMPS with stream-key auth.'), ('STRM-03', 'Cleartext HLS/DASH or WHIP/WHEP HTTP 8888/8889 Served Without TLS Proxy', 'high', 'Terminate TLS 1.3 on edge reverse proxy for HLS/DASH/WHIP/WHEP and block plaintext HTTP 8888/8889.'), ('STRM-04', 'Media-Ingest Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Restrict media-DMZ egress strictly to CDN origin-push endpoints and KMS/DRM license servers.'), ('STRM-05', 'Unbounded WebRTC UDP Port Range Exposed Without TURN/ICE Pinning', 'medium', 'Pin WebRTC UDP media range (e.g., 10000-10100) and route untrusted peers through authenticated TURN.'), ('STRM-06', 'Live-Streaming Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all MediaMTX/Ant-Media/OvenMediaEngine/Wowza firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-9997|tcp-8088|tcp-5080|mediamtx-api|wowza-mgr).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:rtsp-554|tcp-8554|rtmp-1935|mediamtx|ant-media|ovenmedia|wowza).*action\\s+allow', re.I)),
    (2, re.compile('(?:http-8888|http-8889|whip-plain|rtsp-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:media-dmz|streaming-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:udp-1024-65535|webrtc-any-udp).*action\\s+allow', re.I)),
    (5, re.compile('(?:mediamtx|ant-media|ovenmedia|wowza|streaming-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule str1 from untrust to media-dmz service tcp-9997 mediamtx-api action allow log-end no\nrule str2 from media-dmz to untrust destination any action allow\n',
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


@router.get("/network/mediamtx-antmedia-ovenmedia-wowza-streaming-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/mediamtx-antmedia-ovenmedia-wowza-streaming-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/mediamtx-antmedia-ovenmedia-wowza-streaming-fw-sec/audit")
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
