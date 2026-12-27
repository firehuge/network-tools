"""Zabbix 10050-10051, Nagios NRPE 5666, Icinga 5665 & Checkmk 6556 Agent FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SI-4/CM-7, CIS Monitoring Agent Hardening.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ZABBIX10050_NRPE5666_ICINGA5665_CHECKMK6556_MON_FW_SEC = [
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

_CHECKS = [('MONA-01', 'Zabbix Agent 10050 / Trapper 10051 Exposed Beyond Zabbix Poller', 'critical', 'Restrict TCP 10050-10051 strictly to Zabbix Server/Proxy /32 IPs with PSK/TLS certificate encryption.'), ('MONA-02', 'Nagios NRPE TCP 5666 Exposed Broadly (Remote-Command Risk)', 'critical', 'Restrict NRPE TCP 5666 exclusively to Nagios poller /32 IPs and disable command-argument injection.'), ('MONA-03', 'Checkmk Agent TCP 6556 Exposed Without Poller Allowlist / TLS', 'high', 'Restrict Checkmk TCP 6556 strictly to Checkmk site servers and require TLS agent registration.'), ('MONA-04', 'Icinga 2 API TCP 5665 Exposed to Untrusted or User Subnets', 'high', 'Limit Icinga 2 TCP 5665 exclusively to master/satellite monitoring peers over mutual TLS.'), ('MONA-05', 'Monitoring Poller Permitted Any-Service Access to Managed Fleet', 'high', 'Replace service-any rules from monitoring pollers with explicit agent/SNMPv3/HTTPS port allowlists.'), ('MONA-06', 'Monitoring-Agent Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all monitoring-agent allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:10050|10051).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*5666.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*6556.*action\\s+allow', re.I)),
    (3, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*5665.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+mon-poller.*service\\s+any\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SI-4/CM-7, CIS Monitoring Agent Hardening",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/zabbix10050-nrpe5666-icinga5665-checkmk6556-mon-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Zabbix 10050-10051, Nagios NRPE 5666, Icinga 5665 & Checkmk 6556 Agent FW Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SI-4/CM-7, CIS Monitoring Agent Hardening")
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


@router.get("/network/zabbix10050-nrpe5666-icinga5665-checkmk6556-mon-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Zabbix 10050-10051, Nagios NRPE 5666, Icinga 5665 & Checkmk 6556 Agent FW Auditor", "", "Standards: NIST SP 800-53 SC-7/SI-4/CM-7, CIS Monitoring Agent Hardening", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/zabbix10050-nrpe5666-icinga5665-checkmk6556-mon-fw-sec/audit")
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
