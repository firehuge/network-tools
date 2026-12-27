"""Homebox, Grocy, Mealie & Tandoor Facility-Ops Inventory FW Auditor.

Evaluates enterprise firewall rulebases for Homebox, Grocy, Mealie & Tandoor Facility-Ops Inventory FW Auditor exposure,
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

MODULE_CODE = 'FWV187D'
PAGE_TITLE = 'Homebox, Grocy, Mealie & Tandoor Facility-Ops Inventory FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/CM-8/SI-4, OWASP SSRF & Asset-Inventory Containment'

COLS_HOMEBOX_GROCY_MEALIE_TANDOOR_FACILITY_OPS_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('FOPS-01', 'Homebox 7745 / Grocy 9283 / Mealie 9000 / Tandoor Exposed Directly to WAN', 'critical', 'Restrict facility-ops & asset-inventory apps behind SSO/VPN reverse proxy; block raw WAN ports.'), ('FOPS-02', 'URL-Importer / Barcode-Lookup Tier Permitted Egress to RFC1918 / Mgmt VLANs (SSRF)', 'critical', 'Block Mealie/Tandoor/Homebox URL fetchers from reaching internal RFC1918 and cloud metadata IPs.'), ('FOPS-03', 'Unencrypted HTTP Label-Printer / Thermal-Print Raw TCP 9100 Exposed Across Zones', 'high', 'Pin thermal label-printer TCP 9100/IPP access strictly to the inventory app /32 inside facility VLAN.'), ('FOPS-04', 'Facility-Ops Inventory Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Restrict outbound egress strictly to OIDC IdP, SMTP relay, and barcode lookup APIs.'), ('FOPS-05', 'Guest or IoT VLAN Permitted Direct Access to Asset-Inventory APIs', 'medium', 'Block guest/IoT VLANs from reaching Homebox/Grocy inventory APIs.'), ('FOPS-06', 'Facility-Ops Inventory Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Homebox/Grocy/Mealie/Tandoor firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-7745|homebox|tcp-9283|grocy|tcp-9000|mealie|tandoor).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+facility-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|rfc1918-any|metadata).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:jetdirect-9100|tcp-9100-label).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+facility-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:guest-vlan|iot-vlan)\\s+to\\s+facility-dmz.*action\\s+allow', re.I)),
    (5, re.compile('(?:homebox|grocy|mealie|tandoor|facility-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule fo1 from untrust to facility-dmz service tcp-7745 homebox action allow log-end no\nrule fo2 from facility-dmz to mgmt-vlan action allow\n',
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


@router.get("/network/homebox-grocy-mealie-tandoor-facility-ops-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/homebox-grocy-mealie-tandoor-facility-ops-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/homebox-grocy-mealie-tandoor-facility-ops-fw-sec/audit")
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
