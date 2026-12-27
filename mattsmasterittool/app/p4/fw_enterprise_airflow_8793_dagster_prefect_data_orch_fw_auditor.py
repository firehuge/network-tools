"""Apache Airflow 8080/8793, Dagster & Prefect Data-Orchestration FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/AC-4/CM-7, OWASP API Security Top 10.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_AIRFLOW8793_DAGSTER_PREFECT_DATA_ORCH_FW_SEC = [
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

_CHECKS = [('DORF-01', 'Apache Airflow Worker Log TCP 8793 Exposed Outside Webserver', 'critical', 'Restrict Airflow worker log-serving port TCP 8793 strictly to the Airflow Webserver host IP.'), ('DORF-02', 'Airflow / Dagster / Prefect UI Exposed to Untrusted WAN', 'critical', 'Block WAN access to Airflow 8080, Dagster 3000, and Prefect 4200; require OIDC/SSO reverse proxy.'), ('DORF-03', 'DAG Worker Pool Permitted Unrestricted Outbound WAN Egress', 'critical', 'Deny arbitrary outbound internet from Airflow/Dagster workers to stop malicious DAG exfiltration.'), ('DORF-04', 'Metadata DB Port Exposed Beyond Scheduler/Webserver Hosts', 'high', 'Limit Airflow/Prefect metadata database access strictly to scheduler and webserver /32 host IPs.'), ('DORF-05', 'Unencrypted Cleartext Orchestrator API Permitted Cross-Zone', 'medium', 'Enforce TLS 1.2+ on all cross-zone Airflow, Dagster, and Prefect API traffic.'), ('DORF-06', 'Data-Orchestration Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all data-orchestration allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*8793.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:airflow|dagster|prefect|tcp-8080).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+dag-workers\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+user-vlan\\s+to\\s+dag-db.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:8080|8793)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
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


@router.get("/network/airflow8793-dagster-prefect-data-orch-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Apache Airflow 8080/8793, Dagster & Prefect Data-Orchestration FW Auditor")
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


@router.get("/network/airflow8793-dagster-prefect-data-orch-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Apache Airflow 8080/8793, Dagster & Prefect Data-Orchestration FW Auditor", "", "Standards: NIST SP 800-53 SC-7/AC-4/CM-7, OWASP API Security Top 10", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/airflow8793-dagster-prefect-data-orch-fw-sec/audit")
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
