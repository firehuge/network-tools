"""Grafana Loki 3100, Tempo 3200, Mimir 9009 & Jaeger 14250 Tracing FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 AU-9/SC-7/SC-8, CIS Kubernetes & Observability Benchmarks.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_LOKI3100_TEMPO3200_MIMIR9009_JAEGER14250_OBS_FW_SEC = [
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

_CHECKS = [('OBST-01', 'Grafana Loki Push/Query TCP 3100 Exposed to Untrusted/User Zones', 'critical', 'Restrict Loki TCP 3100 strictly to authenticated Promtail/Grafana gateways with X-Scope-OrgID enforcement.'), ('OBST-02', 'Grafana Tempo TCP 3200 / Mimir 9009 Exposed Outside Obs Mesh', 'critical', 'Isolate Tempo 3200 and Mimir 9009 behind mTLS reverse proxies restricted to internal OTel collectors.'), ('OBST-03', 'Jaeger Collector 14250 / Query UI 16686 Exposed Broadly', 'high', 'Block WAN and user-VLAN access to Jaeger 14250/16686; front Query UI with SSO/mTLS.'), ('OBST-04', 'Observability Backend Permitted Unrestricted Outbound Internet', 'high', 'Deny arbitrary outbound WAN from Loki/Tempo/Mimir storage nodes; allowlist object-store VPC endpoints only.'), ('OBST-05', 'Unencrypted gRPC/HTTP Telemetry Permitted Across Trust Zones', 'medium', 'Require TLS 1.2+ / mTLS for cross-zone Loki, Tempo, Mimir, and Jaeger gRPC ingestion.'), ('OBST-06', 'Observability Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all observability-plane allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*3100.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:3200|9009).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:14250|16686).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+obs-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:3100|3200|9009|14250)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 AU-9/SC-7/SC-8, CIS Kubernetes & Observability Benchmarks",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/loki3100-tempo3200-mimir9009-jaeger14250-obs-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Grafana Loki 3100, Tempo 3200, Mimir 9009 & Jaeger 14250 Tracing FW Auditor")
    esc_std = html.escape("NIST SP 800-53 AU-9/SC-7/SC-8, CIS Kubernetes & Observability Benchmarks")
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


@router.get("/network/loki3100-tempo3200-mimir9009-jaeger14250-obs-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Grafana Loki 3100, Tempo 3200, Mimir 9009 & Jaeger 14250 Tracing FW Auditor", "", "Standards: NIST SP 800-53 AU-9/SC-7/SC-8, CIS Kubernetes & Observability Benchmarks", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/loki3100-tempo3200-mimir9009-jaeger14250-obs-fw-sec/audit")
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
