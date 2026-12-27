"""Nextcloud, OwnCloud-OCIS 9200, Seafile 8082 & Syncthing 22000 File-Sync FW Auditor.

Evaluates enterprise firewall rulebases for Nextcloud, OwnCloud-OCIS 9200, Seafile 8082 & Syncthing 22000 File-Sync FW Auditor exposure,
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

MODULE_CODE = "FWV180D"
PAGE_TITLE = "Nextcloud, OwnCloud-OCIS 9200, Seafile 8082 & Syncthing 22000 File-Sync FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SC-8/AC-4, CISA Data-Exfiltration Prevention, ISO 27001 A.8.12"

COLS_NEXTCLOUD_OCIS9200_SEAFILE_SYNCTHING22000_EFSS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('EFSS-01', 'Unmanaged P2P Syncthing Sync TCP/UDP 22000 & Discovery 21027 Permitted to WAN', 'critical', 'Block Syncthing P2P 22000/21027 and global discovery relays from server and user subnets.'), ('EFSS-02', 'OwnCloud OCIS 9200 / Seafile 8082 Backend Port Exposed Direct to WAN', 'critical', 'Block direct WAN access to OCIS 9200 and Seafile 8082; require hardened WAF/TLS edge proxy.'), ('EFSS-03', 'Nextcloud / Seafile App Tier Permitted Unrestricted Outbound WAN (SSRF Risk)', 'high', 'Restrict EFSS server outbound WAN strictly to approved app-store/OIDC/AV-update FQDNs.'), ('EFSS-04', 'Cleartext WebDAV HTTP TCP 80 Permitted Across Trust Zones', 'high', 'Block plaintext HTTP/WebDAV across trust zones; enforce HTTPS TLS 1.2+ with HSTS.'), ('EFSS-05', 'EFSS Object-Storage / Database Backend Reachable from User VLANs', 'high', 'Restrict EFSS PostgreSQL/MariaDB and MinIO/S3 ports strictly to EFSS app host /32 IPs.'), ('EFSS-06', 'Enterprise File-Sync Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all file-sync and share allow and deny firewall rules.')]

_PATTERNS = [
    (0, re.compile('from\\s+(?:any|user-vlan|server-zone)\\s+to\\s+untrust.*(?:syncthing|22000|21027).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:ocis-9200|tcp-9200|seafile-8082|tcp-8082).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:nextcloud-tier|efss-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('(?:webdav-http|nextcloud-http|seafile-http).*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:any|user-vlan)\\s+to\\s+efss-db.*action\\s+allow', re.I)),
    (5, re.compile('(?:nextcloud|ocis|seafile|syncthing).*log-end\\s+no', re.I)),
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


@router.get("/network/nextcloud-ocis9200-seafile-syncthing22000-efss-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/nextcloud-ocis9200-seafile-syncthing22000-efss-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/nextcloud-ocis9200-seafile-syncthing22000-efss-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/nextcloud-ocis9200-seafile-syncthing22000-efss-fw-sec/audit")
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
