"""Jellyfin, Emby, Navidrome & Audiobookshelf Media-Server FW Auditor.

Evaluates enterprise firewall rulebases for Jellyfin, Emby, Navidrome & Audiobookshelf Media-Server FW Auditor exposure,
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

MODULE_CODE = 'FWV186C'
PAGE_TITLE = 'Jellyfin, Emby, Navidrome & Audiobookshelf Media-Server FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/CM-7, DLNA/SSDP Broadcast Containment'

COLS_JELLYFIN_EMBY_NAVIDROME_AUDIOBOOKSHELF_MEDIA_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('MSRV-01', 'Cleartext Jellyfin/Emby HTTP 8096 / Navidrome 4533 / Audiobookshelf 13378 Exposed to WAN', 'critical', 'Block plaintext media ports on WAN; terminate HTTPS TLS 1.3 on reverse proxy with rate-limiting.'), ('MSRV-02', 'UPnP / DLNA SSDP UDP 1900 Multicast Permitted Across Routed Zone Boundaries', 'critical', 'Drop UDP 1900 SSDP and UDP 7359 Jellyfin-discovery at L3 firewall boundaries to prevent amplification.'), ('MSRV-03', 'Media-Server Tier Permitted Lateral Access Into Corporate or Management Subnets', 'high', 'Isolate media-server VLAN from corp-lan and mgmt-vlan; allow only read-only NFS/SMB to NAS.'), ('MSRV-04', 'Media-Server Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Restrict outbound egress strictly to metadata providers (TMDB/MusicBrainz) over HTTPS 443.'), ('MSRV-05', 'Guest VLAN Permitted Direct Access to Media-Server Admin / API Endpoints', 'medium', 'Block guest-VLAN access to media admin APIs; require authenticated client proxy.'), ('MSRV-06', 'Media-Server Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Jellyfin/Emby/Navidrome/Audiobookshelf firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-8096|jellyfin|emby|tcp-4533|navidrome|tcp-13378|audiobookshelf).*action\\s+allow', re.I)),
    (1, re.compile('(?:udp-1900|ssdp-1900|dlna-multicast|udp-7359).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+media-vlan\\s+to\\s+(?:corp-lan|mgmt-vlan|internal).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+media-vlan\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+guest-vlan\\s+to\\s+media-vlan.*action\\s+allow', re.I)),
    (5, re.compile('(?:jellyfin|emby|navidrome|audiobookshelf|media-vlan).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule ms1 from untrust to media-vlan service tcp-8096 jellyfin action allow log-end no\nrule ms2 from untrust to media-vlan service udp-1900 ssdp-1900 action allow\n',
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


@router.get("/network/jellyfin-emby-navidrome-audiobookshelf-media-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/jellyfin-emby-navidrome-audiobookshelf-media-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/jellyfin-emby-navidrome-audiobookshelf-media-fw-sec/audit")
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
