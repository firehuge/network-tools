"""Logstash 5044, Fluentd 24224, Cribl 4200 & Vector Log-Pipeline Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 AU-9/SC-7/SC-8, CIS Logging Benchmarks, SOC 2 CC7.2.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_LOGSTASH5044_FLUENTD24224_CRIBL4200_LOGPIPE_FW_SEC = [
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

_CHECKS = [('LOGP-01', 'Logstash Beats TCP 5044 Exposed to Untrusted WAN or User VLANs', 'critical', 'Restrict TCP 5044 strictly to internal shipper subnets with mutual TLS client certificates.'), ('LOGP-02', 'Fluentd Forward TCP 24224 Unauthenticated / Broad Subnet Allow', 'critical', 'Enforce shared-key/TLS on TCP 24224 and limit source CIDRs to authorized log-forwarder hosts.'), ('LOGP-03', 'Cribl Stream Leader 4200 / UI 9000 Exposed Outside OOB Management', 'high', 'Isolate Cribl Stream Leader/Worker control traffic (TCP 4200/9000) to OOB management VLANs.'), ('LOGP-04', 'Log-Pipeline Collectors Permitted Unrestricted Outbound WAN', 'high', 'Block direct internet egress from log aggregators; allowlist only approved SIEM/archive endpoints.'), ('LOGP-05', 'Cleartext UDP 514 / Non-TLS Beats Permitted Across Trust Zones', 'medium', 'Replace cross-zone UDP 514 and plaintext Beats with TLS 6514 / mTLS 5044.'), ('LOGP-06', 'Log-Pipeline Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all telemetry-pipeline allow and deny firewall policies.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*5044.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*24224.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:4200|9000).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+log-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('udp-514.*action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 AU-9/SC-7/SC-8, CIS Logging Benchmarks, SOC 2 CC7.2",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/logstash5044-fluentd24224-cribl4200-logpipe-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Logstash 5044, Fluentd 24224, Cribl 4200 & Vector Log-Pipeline Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 AU-9/SC-7/SC-8, CIS Logging Benchmarks, SOC 2 CC7.2")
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


@router.get("/network/logstash5044-fluentd24224-cribl4200-logpipe-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Logstash 5044, Fluentd 24224, Cribl 4200 & Vector Log-Pipeline Firewall Auditor", "", "Standards: NIST SP 800-53 AU-9/SC-7/SC-8, CIS Logging Benchmarks, SOC 2 CC7.2", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/logstash5044-fluentd24224-cribl4200-logpipe-fw-sec/audit")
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
