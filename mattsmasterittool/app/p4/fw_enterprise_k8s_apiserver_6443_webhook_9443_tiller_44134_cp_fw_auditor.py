"""Enterprise Kubernetes API Server (6443), Admission Webhook (8443/9443) & Tiller (44134) Control-Plane Firewall Auditor.

Standard: CIS Kubernetes Benchmark / NSA-CISA Kubernetes Hardening Guide / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_K8S_APISERVER6443_WEBHOOK9443_TILLER44134_FW_SEC = [
    ('device_name', 'Kubernetes cluster-edge firewall or VPC gateway hostname', 'text'),
    ('kube_apiserver_6443_cidr_allowlisted', 'True when Kubernetes API server 6443 is blocked from WAN and CIDR-allowlisted', 'bool'),
    ('kube_insecure_8080_tiller_44134_blocked', 'True when legacy insecure port 8080 and Tiller 44134 are denied', 'bool'),
    ('admission_webhook_9443_cp_only', 'True when admission webhooks 8443/9443 are isolated to control-plane subnets', 'bool'),
    ('pod_cidr_to_cp_api_restricted', 'True when workload pod CIDRs are restricted from API-server and metadata egress', 'bool'),
    ('k8s_cp_probes_logged_siem', 'True when unauthorized Kubernetes control-plane probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('kube_apiserver_6443_cidr_allowlisted', 'Kubernetes API Server TCP 6443 Blocked from Public WAN & Allowlisted to Bastion/CI CIDRs', 25, 'Restrict Kubernetes API server TCP 6443 strictly to admin PAW, bastion, and verified CI/CD runner CIDRs; block public WAN access.'),
    ('kube_insecure_8080_tiller_44134_blocked', 'Legacy Insecure API Port 8080 & Helm v2 Tiller TCP 44134 Explicitly Denied', 25, 'Deny TCP 8080 and TCP 44134 across all cluster and VPC zones to prevent unauthenticated cluster-admin takeover.'),
    ('admission_webhook_9443_cp_only', 'Validating/Mutating Admission Webhooks (8443/9443) Isolated Strictly to Control-Plane Subnets', 25, 'Permit traffic to webhook services on TCP 8443/9443 exclusively from Kubernetes API server control-plane nodes with mTLS.'),
    ('pod_cidr_to_cp_api_restricted', 'Workload Pod CIDRs Restricted from Unrestricted API-Server & Cloud-Metadata Egress', 15, 'Block default workload pods from reaching external control-plane endpoints and cloud metadata IPs unless explicitly bound via ServiceAccount policy.'),
    ('k8s_cp_probes_logged_siem', 'Unauthorized TCP 6443/8080/9443/44134 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting Kubernetes control-plane ports to SOC SIEM for automated cluster-recon alerting.'),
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
        raw_items = [{'device_name': 'fw-k8s-cp-01.example.com', 'kube_apiserver_6443_cidr_allowlisted': True, 'kube_insecure_8080_tiller_44134_blocked': True, 'admission_webhook_9443_cp_only': True, 'pod_cidr_to_cp_api_restricted': True, 'k8s_cp_probes_logged_siem': True}, {'device_name': 'fw-legacy-k8s-02.example.net', 'kube_apiserver_6443_cidr_allowlisted': False, 'kube_insecure_8080_tiller_44134_blocked': False, 'admission_webhook_9443_cp_only': False, 'pod_cidr_to_cp_api_restricted': False, 'k8s_cp_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV154A',
        "title": 'Enterprise Kubernetes API Server (6443), Admission Webhook (8443/9443) & Tiller (44134) Control-Plane Firewall Auditor',
        "standard": 'CIS Kubernetes Benchmark / NSA-CISA Kubernetes Hardening Guide / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/k8s-apiserver6443-webhook9443-tiller44134-fw-sec/audit")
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


@router.get("/network/k8s-apiserver6443-webhook9443-tiller44134-fw-sec/report.md")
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
