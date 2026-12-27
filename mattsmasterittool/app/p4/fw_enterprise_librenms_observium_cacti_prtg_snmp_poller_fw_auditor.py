"""LibreNMS, Observium, Cacti & PRTG-Probe SNMP-Poller Firewall Auditor.

Evaluates enterprise firewall rulebases for LibreNMS, Observium, Cacti & PRTG-Probe SNMP-Poller Firewall Auditor exposure,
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

MODULE_CODE = "FWV182D"
PAGE_TITLE = "LibreNMS, Observium, Cacti & PRTG-Probe SNMP-Poller Firewall Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4/CM-7, RFC 3414 SNMPv3 USM, CISA Network Monitoring Hardening"

COLS_LIBRENMS_OBSERVIUM_CACTI_PRTG_SNMP_POLLER_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('SNMP-01', 'Legacy Cleartext SNMPv1/v2c UDP 161 Permitted Broadly Across Network Zones', 'critical', 'Block SNMPv1/v2c UDP 161; migrate to SNMPv3 authPriv and restrict source strictly to poller /32 IPs.'), ('SNMP-02', 'LibreNMS / Observium / Cacti / PRTG Web Console Exposed to Untrusted WAN', 'critical', 'Block WAN access to network-monitoring dashboards; restrict strictly to OOB NOC/admin subnets.'), ('SNMP-03', 'SNMP Poller Permitted Any-Service Access Into OOB Device Management VLAN', 'high', 'Replace service-any rules from LibreNMS/PRTG pollers with explicit UDP 161/162 and ICMP only.'), ('SNMP-04', 'Monitoring Poller Servers Permitted Unrestricted Outbound Internet Egress', 'high', 'Deny arbitrary WAN egress from monitoring pollers that hold SNMPv3/WMI/API credentials.'), ('SNMP-05', 'Unauthenticated NetFlow/sFlow/SNMP-Trap UDP 2055/6343/162 Open to Any Source', 'medium', 'Scope NetFlow 2055, sFlow 6343, and SNMP-Trap 162 ingress strictly to authorized router/switch IPs.'), ('SNMP-06', 'SNMP-Poller Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all SNMP-poller and NMS allow and deny firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:snmp-v2c|udp-161|snmp-161).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:librenms|observium|cacti|prtg-ui).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:snmp-poller|librenms|prtg-probe)\\s+to\\s+oob-mgmt.*service\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:snmp-poller|nms-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:udp-2055|udp-6343|udp-162).*action\\s+allow', re.I)),
    (5, re.compile('(?:librenms|observium|cacti|prtg).*log-end\\s+no', re.I)),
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


@router.get("/network/librenms-observium-cacti-prtg-snmp-poller-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/librenms-observium-cacti-prtg-snmp-poller-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/librenms-observium-cacti-prtg-snmp-poller-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/librenms-observium-cacti-prtg-snmp-poller-fw-sec/audit")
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
