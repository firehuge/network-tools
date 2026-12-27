"""Kamailio, OpenSIPS, FreeSWITCH & Asterisk SIP-Trunk / VoIP-SBC FW Auditor.

Evaluates enterprise firewall rulebases for Kamailio, OpenSIPS, FreeSWITCH & Asterisk SIP-Trunk / VoIP-SBC FW Auditor exposure,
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

MODULE_CODE = "FWV182B"
PAGE_TITLE = "Kamailio, OpenSIPS, FreeSWITCH & Asterisk SIP-Trunk / VoIP-SBC FW Auditor"
STANDARDS = "NIST SP 800-58 VoIP Security, NIST SP 800-53 SC-7/SC-8, RFC 3261/5630 SIPS/SRTP"

COLS_KAMAILIO_OPENSIPS_FREESWITCH_ASTERISK_SIP_SBC_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('VOIP-01', 'Unauthenticated SIP UDP/TCP 5060 Exposed to Any WAN Source (Toll-Fraud Risk)', 'critical', 'Restrict SIP 5060/5061 strictly to contracted SIP-trunk carrier /32 IPs and require TLS 5061.'), ('VOIP-02', 'FreeSWITCH ESL TCP 8021 / Asterisk AMI 5038 Exposed Outside PBX Management', 'critical', 'Block WAN and user-VLAN access to FreeSWITCH ESL 8021 and Asterisk AMI 5038; bind localhost/OOB only.'), ('VOIP-03', 'Unencrypted RTP Media UDP 10000-20000 Permitted Without SRTP Policy', 'high', 'Enforce SRTP/DTLS-SRTP media encryption and pin RTP UDP ranges strictly to carrier media gateways.'), ('VOIP-04', 'VoIP PBX / SBC Tier Permitted Unrestricted Outbound Internet Egress', 'high', 'Restrict PBX/SBC outbound traffic strictly to carrier SIP/RTP peers and E911/STIR-SHAKEN APIs.'), ('VOIP-05', 'SIP ALG Enabled on Perimeter Firewall Breaking TLS/SRTP Signaling', 'medium', 'Disable legacy SIP ALG on perimeter firewalls when using dedicated Kamailio/OpenSIPS SBCs.'), ('VOIP-06', 'VoIP / SIP-SBC Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all SIP-trunk and VoIP-SBC allow and deny firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:udp-5060|tcp-5060|sip-5060|kamailio|opensips|asterisk).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:tcp-8021|esl-8021|tcp-5038|ami-5038).*action\\s+allow', re.I)),
    (2, re.compile('(?:rtp-plain|udp-10000-20000-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:voip-tier|pbx-tier|sbc-dmz)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:sip-alg\\s+enable|alg\\s+sip\\s+on)', re.I)),
    (5, re.compile('(?:kamailio|opensips|freeswitch|asterisk|sip-sbc).*log-end\\s+no', re.I)),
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


@router.get("/network/kamailio-opensips-freeswitch-asterisk-sip-sbc-fw-sec", response_class=HTMLResponse)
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
        f"<p><a href=\"/network/kamailio-opensips-freeswitch-asterisk-sip-sbc-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/kamailio-opensips-freeswitch-asterisk-sip-sbc-fw-sec/export.md", response_class=PlainTextResponse)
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


@router.post("/api/v1/network/kamailio-opensips-freeswitch-asterisk-sip-sbc-fw-sec/audit")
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
