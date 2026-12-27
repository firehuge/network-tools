"""Velociraptor 8000, Osquery-Fleet, LimaCharlie & GRR DFIR-Triage FW Auditor.

Evaluates enterprise firewall rulebases for Velociraptor 8000, Osquery-Fleet, LimaCharlie & GRR DFIR-Triage FW Auditor exposure,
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

MODULE_CODE = "FWV182C"
PAGE_TITLE = "Velociraptor 8000, Osquery-Fleet, LimaCharlie & GRR DFIR-Triage FW Auditor"
STANDARDS = "NIST SP 800-61r2 Incident Handling, NIST SP 800-53 IR-4/SC-7/AU-9, CISA IR Playbook"

COLS_VELOCIRAPTOR8000_OSQUERY_FLEET_LIMACHARLIE_DFIR_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('DFIR-01', 'Velociraptor Admin GUI TCP 8889 Exposed to Untrusted WAN or User VLANs', 'critical', 'Separate Velociraptor client frontend (8000) from Admin GUI (8889); restrict 8889 to IR OOB VPN.'), ('DFIR-02', 'Osquery Fleet / GRR Admin Console Exposed Without OOB/MFA Scoping', 'critical', 'Restrict FleetDM and GRR admin APIs to SOC/IR management subnets with SSO + hardware MFA.'), ('DFIR-03', 'DFIR Evidence-Store / Artifact Bucket Reachable from Managed Endpoint Subnets', 'critical', 'Enforce write-once ingestion via DFIR server only; block direct endpoint access to evidence storage.'), ('DFIR-04', 'DFIR Collector Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist only approved threat-intel, LimaCharlie cloud-ingest, and signed-binary update FQDNs.'), ('DFIR-05', 'Unencrypted Cleartext Endpoint-Triage Telemetry Permitted Cross-Zone', 'high', 'Enforce TLS 1.2+ with pinned CA certificates on all Velociraptor, Osquery, and GRR agent traffic.'), ('DFIR-06', 'DFIR / Endpoint-Triage Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all DFIR and endpoint-triage allow and deny firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:velociraptor-gui|tcp-8889).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:osquery-fleet-admin|grr-admin).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:any|user-vlan|server-zone)\\s+to\\s+dfir-evidence.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:dfir-tier|velociraptor-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:velociraptor-http|osquery-plain|grr-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:velociraptor|osquery|limacharlie|grr).*log-end\\s+no', re.I)),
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


@router.get("/network/velociraptor8000-osquery-fleet-limacharlie-dfir-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/velociraptor8000-osquery-fleet-limacharlie-dfir-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/velociraptor8000-osquery-fleet-limacharlie-dfir-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/velociraptor8000-osquery-fleet-limacharlie-dfir-fw-sec/audit")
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
