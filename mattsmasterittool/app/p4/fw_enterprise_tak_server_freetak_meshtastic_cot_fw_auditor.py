"""TAK Server, FreeTAKServer & Meshtastic CoT Tactical-Gateway FW Auditor.

Evaluates enterprise firewall rulebases for TAK Server, FreeTAKServer & Meshtastic CoT Tactical-Gateway FW Auditor exposure,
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

MODULE_CODE = 'FWV198B'
PAGE_TITLE = 'TAK Server, FreeTAKServer & Meshtastic CoT Tactical-Gateway FW Auditor'
STANDARDS = 'NIST SP 800-53 SC-7/SC-8/IA-3, Cursor-on-Target (CoT) mTLS 8089 & Mission-Sync Isolation'

COLS_TAK_SERVER_FREETAK_MESHTASTIC_COT_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('TAKF-01', 'TAK Server 8443 / FreeTAKServer / Meshtastic WebUI Exposed Directly to WAN Without mTLS/VPN', 'critical', 'Restrict TAK/FreeTAK admin portals and certificate-enrollment endpoints behind mTLS + VPN/WAF.'), ('TAKF-02', 'Tactical-Gateway DMZ Permitted Lateral Access to Corp LAN or OOB Mgmt VLAN', 'critical', 'Block tak-dmz from reaching mgmt-vlan, oob-mgmt, corp-lan, and RFC1918-any.'), ('TAKF-03', 'TAK PostGIS 5432 / Marti-DB / MQTT 1883 Bridge Exposed Outside TAK Tier', 'high', 'Pin PostGIS 5432 and Meshtastic MQTT broker ports strictly to tak-dmz /32 hosts.'), ('TAKF-04', 'TAK / Meshtastic Gateway Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Allowlist tak-dmz egress strictly to federated TAK peers, NTP/GNSS, and approved tile servers.'), ('TAKF-05', 'Unencrypted CoT TCP 8087 / Cleartext MQTT 1883 Permitted Instead of mTLS 8089 / MQTTS 8883', 'medium', 'Enforce mTLS TCP 8089 for CoT streams and TLS 8883 for Meshtastic MQTT relays.'), ('TAKF-06', 'TAK / Meshtastic Tactical-Gateway Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all tak-dmz and CoT-federation firewall policies.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tak-admin|freetak|meshtastic-ui).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+tak-dmz\\s+to\\s+(?:mgmt-vlan|oob-mgmt|corp-lan|rfc1918-any).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+tak-db.*(?:postgis-5432|mqtt-1883).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+tak-dmz\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:cot-8087-plain|mqtt-1883-plain|tak-http).*action\\s+allow', re.I)),
    (5, re.compile('(?:tak-admin|freetak|meshtastic-ui|tak-dmz).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": "rule t1 from untrust to tak-dmz service tak-admin action allow log-end no\nrule t2 from tak-dmz to mgmt-vlan action allow\n",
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


@router.get("/network/tak-server-freetak-meshtastic-cot-fw-sec", response_class=HTMLResponse)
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


@router.get("/network/tak-server-freetak-meshtastic-cot-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/tak-server-freetak-meshtastic-cot-fw-sec/audit")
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
