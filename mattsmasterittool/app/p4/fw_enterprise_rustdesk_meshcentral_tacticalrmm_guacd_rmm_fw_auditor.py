"""RustDesk 21115-21119, MeshCentral, TacticalRMM & Guacamole-guacd 4822 RMM FW Auditor.

Evaluates enterprise firewall rulebases for RustDesk 21115-21119, MeshCentral, TacticalRMM & Guacamole-guacd 4822 RMM FW Auditor exposure,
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

MODULE_CODE = "FWV180B"
PAGE_TITLE = "RustDesk 21115-21119, MeshCentral, TacticalRMM & Guacamole-guacd 4822 RMM FW Auditor"
STANDARDS = "CISA RMM Cyber Defense Plan, NIST SP 800-53 AC-17/SC-7, MITRE ATT&CK T1219"

COLS_RUSTDESK_MESHCENTRAL_TACTICALRMM_GUACD_RMM_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('RMMF-01', 'Apache Guacamole guacd Daemon TCP 4822 Exposed Beyond Webapp Host', 'critical', 'Restrict guacd TCP 4822 strictly to the Guacamole Tomcat webapp /32 IP over TLS.'), ('RMMF-02', 'Unmanaged Public RustDesk Relay Ports 21115-21119 Permitted Outbound', 'critical', 'Block public RustDesk relays; allow TCP/UDP 21115-21119 ONLY to your self-hosted hbbs/hbbr relay IP.'), ('RMMF-03', 'MeshCentral / TacticalRMM Admin Console Exposed to Untrusted WAN', 'critical', 'Separate RMM agent check-in endpoints from admin consoles; restrict admin UIs to OOB VPN + MFA.'), ('RMMF-04', 'RMM Server Permitted Direct Unfiltered Lateral Access to Domain Controllers', 'high', 'Enforce jump-tier segmentation and explicit protocol scoping between RMM servers and Tier-0 AD.'), ('RMMF-05', 'Remote-Support Relay Rules Missing Geo-Fence / IPS Profile', 'medium', 'Attach IPS and strict country/ASN geo-fence rules on self-hosted RMM relay ingress.'), ('RMMF-06', 'RMM / Remote-Support Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all RMM and remote-support allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:guacd|tcp-4822).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:any|user-vlan|server-zone)\\s+to\\s+untrust.*(?:rustdesk|21115|21116|21117).*destination\\s+any.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:meshcentral-admin|tacticalrmm-admin).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:rmm-tier|tacticalrmm)\\s+to\\s+(?:tier0-ad|dc-subnet).*service\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:rustdesk|meshcentral|tacticalrmm).*ips-profile\\s+none', re.I)),
    (5, re.compile('(?:rustdesk|meshcentral|tacticalrmm|guacd).*log-end\\s+no', re.I)),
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


@router.get("/network/rustdesk-meshcentral-tacticalrmm-guacd-rmm-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/rustdesk-meshcentral-tacticalrmm-guacd-rmm-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/rustdesk-meshcentral-tacticalrmm-guacd-rmm-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/rustdesk-meshcentral-tacticalrmm-guacd-rmm-fw-sec/audit")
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
