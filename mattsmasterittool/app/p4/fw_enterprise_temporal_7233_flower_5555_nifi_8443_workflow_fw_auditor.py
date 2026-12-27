"""Enterprise Temporal (7233), Celery Flower (5555) & Apache NiFi (8080/8443) Workflow-Orchestration Firewall Auditor.

Standard: OWASP API Security / NIST SP 800-53 SC-7 / SC-8 / CIS Orchestration Hardening
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_TEMPORAL7233_FLOWER5555_NIFI8443_FW_SEC = [
    ('device_name', 'Workflow-orchestration firewall hostname', 'text'),
    ('temporal_7233_mtls_worker_only', 'True when Temporal gRPC 7233 is restricted to worker subnets with mTLS', 'bool'),
    ('celery_flower_5555_blocked_from_wan', 'True when Celery Flower 5555 is blocked from WAN and SSO-gated', 'bool'),
    ('apache_nifi_8080_blocked_8443_mtls', 'True when NiFi 8080 is blocked and HTTPS 8443 enforces mTLS/OIDC', 'bool'),
    ('workflow_worker_egress_allowlisted', 'True when workflow worker subnets enforce strict egress allowlists', 'bool'),
    ('workflow_plane_probes_logged_siem', 'True when unauthorized workflow-plane probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('temporal_7233_mtls_worker_only', 'Temporal Frontend gRPC TCP 7233 Restricted to Authenticated Worker Subnets with mTLS', 25, 'Restrict Temporal gRPC TCP 7233 strictly to workflow worker VLANs and enforce client-certificate mTLS.'),
    ('celery_flower_5555_blocked_from_wan', 'Celery Flower Dashboard TCP 5555 Blocked from WAN & Gated Behind SSO Proxy', 25, 'Never expose Celery Flower TCP 5555 directly; isolate behind an authenticated HTTPS SSO reverse proxy.'),
    ('apache_nifi_8080_blocked_8443_mtls', 'Apache NiFi Cleartext 8080 Blocked; HTTPS 8443 Enforces mTLS/OIDC & Admin VRF', 25, 'Block unauthenticated NiFi TCP 8080 to prevent ExecuteProcess RCE; enforce HTTPS 8443 with mTLS/OIDC from admin subnets only.'),
    ('workflow_worker_egress_allowlisted', 'Workflow Workers Enforce Egress Allowlists Blocking Arbitrary C2 & IMDS', 15, 'Apply default-deny outbound firewall rules to Temporal, Celery, and NiFi worker subnets so compromised tasks cannot exfiltrate data.'),
    ('workflow_plane_probes_logged_siem', 'Unauthorized TCP 5555/7233/8080/8233/8443 Probes Logged to SOC SIEM', 10, 'Log denied connections to workflow-orchestration ports to SIEM for automated RCE exploitation detection.'),
]


def _grade(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "low"
    if score >= 80:
        return "B", "low"
    if score >= 70:
        return "C", "medium"
    if score >= 60:
        return "D", "high"
    return "F", "critical"


def audit_target(item: dict) -> dict:
    score = 0
    findings = []
    res = {'device_name': str(item.get('device_name') or "unnamed-target.example.com")}
    for key, label, weight, remediation in CHECKS:
        passed = bool(item.get(key, False))
        res[key] = passed
        if passed:
            score += weight
        else:
            findings.append({"control": key, "label": label, "weight": weight, "remediation": remediation})
    grade, risk = _grade(score)
    res["score"] = score
    res["grade"] = grade
    res["risk_level"] = risk
    res["findings"] = findings
    return res


def run_audit(payload: dict) -> dict:
    raw_items = payload.get("items") or payload.get("targets")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [{'device_name': 'fw-workflow-plane-01.example.com', 'temporal_7233_mtls_worker_only': True, 'celery_flower_5555_blocked_from_wan': True, 'apache_nifi_8080_blocked_8443_mtls': True, 'workflow_worker_egress_allowlisted': True, 'workflow_plane_probes_logged_siem': True}, {'device_name': 'fw-legacy-etl-02.example.org', 'temporal_7233_mtls_worker_only': False, 'celery_flower_5555_blocked_from_wan': False, 'apache_nifi_8080_blocked_8443_mtls': False, 'workflow_worker_egress_allowlisted': False, 'workflow_plane_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV153B',
        "title": 'Enterprise Temporal (7233), Celery Flower (5555) & Apache NiFi (8080/8443) Workflow-Orchestration Firewall Auditor',
        "standard": 'OWASP API Security / NIST SP 800-53 SC-7 / SC-8 / CIS Orchestration Hardening',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/temporal7233-flower5555-nifi8443-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _ = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(run_audit(payload))


@router.get("/network/temporal7233-flower5555-nifi8443-fw-sec/report.md")
async def md_report():
    report = run_audit({})
    lines = [
        f"# {report['title']}",
        "",
        f"- Standard: {report['standard']}",
        f"- Average Score: {report['average_score']}/100 (Grade {report['grade']}, Risk: {report['risk_level']})",
        "",
        "| Target | Score | Grade | Risk | Findings |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for item in report["items"]:
        lines.append(
            f"| {item['device_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
