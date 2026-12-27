"""Camunda 8 Zeebe 26500, Windmill & Kestra Workflow-Orchestrator Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/AC-4/CM-7, OWASP API Security Top 10.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CAMUNDA_ZEEBE26500_WINDMILL_KESTRA_ORCH_FW_SEC = [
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

_CHECKS = [('ORCH-01', 'Camunda Zeebe Gateway TCP 26500 / Cluster 26501-26502 Exposed Broadly', 'critical', 'Restrict Zeebe 26500 strictly to authorized job-workers over mTLS and isolate 26501-26502 inside the cluster VLAN.'), ('ORCH-02', 'Windmill / Kestra Control-Plane UI Exposed to Untrusted WAN', 'critical', 'Restrict Windmill and Kestra admin consoles to OOB/SSO-authenticated management subnets.'), ('ORCH-03', 'Workflow Worker Pool Permitted Unrestricted Outbound Internet Egress', 'high', 'Constrain workflow script-runner outbound egress to explicit allow-listed API endpoints.'), ('ORCH-04', 'Workflow Engine Permitted Direct Cleartext Access to Secret/DB Tiers', 'high', 'Require TLS 1.2+ and per-workflow service-account firewall scoping to backend databases.'), ('ORCH-05', 'Workflow Orchestrator Management API Missing Rate-Limit / IPS Profile', 'medium', 'Attach IPS/DDoS protection profiles on orchestrator API gateway rules.'), ('ORCH-06', 'Workflow-Orchestrator Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all workflow-orchestrator allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:26500|26501|26502).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:windmill-ui|kestra-8080).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+orch-workers\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+orch-zone.*service\\s+tcp-(?:5432|3306)(?!-tls).*action\\s+allow', re.I)),
    (4, re.compile('service\\s+zeebe-26500(?!.*profile-setting).*action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/AC-4/CM-7, OWASP API Security Top 10",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/camunda-zeebe26500-windmill-kestra-orch-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Camunda 8 Zeebe 26500, Windmill & Kestra Workflow-Orchestrator Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/AC-4/CM-7, OWASP API Security Top 10")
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


@router.get("/network/camunda-zeebe26500-windmill-kestra-orch-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Camunda 8 Zeebe 26500, Windmill & Kestra Workflow-Orchestrator Firewall Auditor", "", "Standards: NIST SP 800-53 SC-7/AC-4/CM-7, OWASP API Security Top 10", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/camunda-zeebe26500-windmill-kestra-orch-fw-sec/audit")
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
