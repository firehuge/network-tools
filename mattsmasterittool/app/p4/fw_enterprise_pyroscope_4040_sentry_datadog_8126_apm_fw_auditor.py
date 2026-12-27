"""Pyroscope 4040, Sentry Relay & Datadog Agent 8125-8126 APM Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AU-9, CIS Observability & APM Hardening.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PYROSCOPE4040_SENTRY_DATADOG8126_APM_FW_SEC = [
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

_CHECKS = [('APMF-01', 'Pyroscope Continuous Profiler TCP 4040 Exposed to User/WAN Zones', 'critical', 'Restrict Pyroscope TCP 4040 strictly to internal profiling agents behind authenticated TLS gateway.'), ('APMF-02', 'Datadog Agent APM TCP 8126 / DogStatsD UDP 8125 Exposed Cross-Zone', 'high', 'Keep Datadog 8125/8126 bound to host loopback or isolated pod-to-node DaemonSet subnets only.'), ('APMF-03', 'Sentry Self-Hosted Admin / Relay Exposed Without TLS/Allowlist', 'high', 'Restrict Sentry admin routes to OOB management and enforce TLS 1.2+ on Relay ingestion endpoints.'), ('APMF-04', 'APM Collectors Permitted Unrestricted Outbound Internet Egress', 'high', 'Scope APM egress strictly to approved SaaS intake FQDNs/IP ranges and block arbitrary WAN destinations.'), ('APMF-05', 'Unencrypted Cleartext APM Trace Streams Permitted Cross-Zone', 'medium', 'Enforce TLS 1.2+ on cross-zone Pyroscope, Sentry, and APM trace ingestion.'), ('APMF-06', 'APM Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all APM telemetry allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*4040.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8125|8126).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*sentry-admin.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+apm-zone\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:4040|8126)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SC-8/AU-9, CIS Observability & APM Hardening",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/pyroscope4040-sentry-datadog8126-apm-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Pyroscope 4040, Sentry Relay & Datadog Agent 8125-8126 APM Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AU-9, CIS Observability & APM Hardening")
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


@router.get("/network/pyroscope4040-sentry-datadog8126-apm-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Pyroscope 4040, Sentry Relay & Datadog Agent 8125-8126 APM Firewall Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AU-9, CIS Observability & APM Hardening", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/pyroscope4040-sentry-datadog8126-apm-fw-sec/audit")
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
