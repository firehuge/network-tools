"""Pi-hole, AdGuard-Home 3000, Technitium-DNS 5380 & Blocky DNS-Filter FW Auditor.

Evaluates enterprise firewall rulebases for Pi-hole, AdGuard-Home 3000, Technitium-DNS 5380 & Blocky DNS-Filter FW Auditor exposure,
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

MODULE_CODE = "FWV181D"
PAGE_TITLE = "Pi-hole, AdGuard-Home 3000, Technitium-DNS 5380 & Blocky DNS-Filter FW Auditor"
STANDARDS = "NIST SP 800-81-2 Secure DNS, NIST SP 800-53 SC-7/SC-20, CISA Protective DNS"

COLS_PIHOLE_ADGUARD3000_TECHNITIUM5380_BLOCKY_DNSFLT_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('DNSF-01', 'Recursive DNS Filter UDP/TCP 53 Exposed to Untrusted WAN (Open Resolver)', 'critical', 'Block all WAN ingress to UDP/TCP 53 to prevent DNS amplification DDoS abuse.'), ('DNSF-02', 'Technitium 5380 / AdGuard-Home 3000 / Pi-hole Admin UI Exposed Broadly', 'critical', 'Restrict DNS-filter admin consoles (TCP 5380/3000/80) strictly to OOB management subnets.'), ('DNSF-03', 'User/Server Subnets Permitted Direct Outbound UDP/53 Bypassing DNS Filter', 'high', 'Deny direct client egress to external UDP/TCP 53 and DoH/DoT; force all queries through internal resolvers.'), ('DNSF-04', 'DNS-Filter Upstream Forwarding Permitted Over Cleartext UDP 53 Only', 'medium', 'Enforce encrypted DoT (TCP 853) or DoH (443) to verified Protective DNS upstreams.'), ('DNSF-05', 'Unauthorized AXFR Zone-Transfer TCP 53 Permitted Outside Secondary DNS', 'high', 'Restrict DNS TCP 53 zone-transfers strictly to authorized secondary resolver /32 IPs with TSIG.'), ('DNSF-06', 'DNS-Filter Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all DNS-filter allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:pihole|adguard|technitium|blocky|udp-53|dns-53).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:tcp-5380|technitium-ui|adguard-3000|pihole-admin).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|server-zone)\\s+to\\s+untrust.*(?:udp-53|dns-any|tcp-853).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:dns-filter|pihole|adguard|technitium)\\s+to\\s+untrust.*udp-53-plain.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:any|user-vlan|untrust)\\s+to\\s+dns-filter.*axfr.*action\\s+allow', re.I)),
    (5, re.compile('(?:pihole|adguard|technitium|blocky).*log-end\\s+no', re.I)),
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


@router.get("/network/pihole-adguard3000-technitium5380-blocky-dnsflt-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/pihole-adguard3000-technitium5380-blocky-dnsflt-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/pihole-adguard3000-technitium5380-blocky-dnsflt-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/pihole-adguard3000-technitium5380-blocky-dnsflt-fw-sec/audit")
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
