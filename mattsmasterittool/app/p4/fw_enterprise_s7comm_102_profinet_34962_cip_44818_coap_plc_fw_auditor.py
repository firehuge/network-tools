"""Siemens S7comm 102, Profinet 34962, EtherNet/IP CIP 44818 & CoAP PLC FW Auditor.

Offline-first enterprise firewall security auditor aligned with IEC 62443-3-3, NIST SP 800-82 Rev 3, CISA ICS Advisory Hardening.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_S7COMM102_PROFINET34962_CIP44818_COAP_PLC_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('PLC-01', 'Siemens S7comm TCP 102 Exposed to IT Corporate or Untrusted Zones', 'critical', 'Block TCP 102 across IT/OT boundaries; restrict S7comm strictly to Level-2 engineering workstations inside OT.'), ('PLC-02', 'EtherNet/IP CIP TCP/UDP 44818 Exposed Outside OT Control Zone', 'critical', 'Isolate CIP 44818 and 2222 strictly within Level-1/Level-2 PLC networks with read-only historian DMZ brokers.'), ('PLC-03', 'Profinet RPC 34962-34964 Permitted Across Routed IT Subnets', 'high', 'Confine Profinet RT/RPC ports strictly to local OT cell VLANs; drop at L3 IT/OT firewalls.'), ('PLC-04', 'Plaintext CoAP UDP 5683 Permitted Instead of CoAPS DTLS 5684', 'high', 'Block cleartext CoAP UDP 5683 across zones and require CoAPS DTLS 5684 with certificate auth.'), ('PLC-05', 'OT/PLC Subnet Permitted Direct Outbound Internet Egress', 'critical', 'Enforce explicit deny-all outbound WAN rules from Level-1/Level-2 PLC subnets.'), ('PLC-06', 'OT/PLC Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all OT perimeter allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|corp-it|user-vlan)|source\\s+any).*102.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|corp-it|user-vlan)|source\\s+any).*44818.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|corp-it|user-vlan)|source\\s+any).*34962.*action\\s+allow', re.I)),
    (3, re.compile('udp-5683.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+ot-plc-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "IEC 62443-3-3, NIST SP 800-82 Rev 3, CISA ICS Advisory Hardening",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/s7comm102-profinet34962-cip44818-coap-plc-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Siemens S7comm 102, Profinet 34962, EtherNet/IP CIP 44818 & CoAP PLC FW Auditor")
    esc_std = html.escape("IEC 62443-3-3, NIST SP 800-82 Rev 3, CISA ICS Advisory Hardening")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/s7comm102-profinet34962-cip44818-coap-plc-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Siemens S7comm 102, Profinet 34962, EtherNet/IP CIP 44818 & CoAP PLC FW Auditor", "", "Standards: IEC 62443-3-3, NIST SP 800-82 Rev 3, CISA ICS Advisory Hardening", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/s7comm102-profinet34962-cip44818-coap-plc-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
