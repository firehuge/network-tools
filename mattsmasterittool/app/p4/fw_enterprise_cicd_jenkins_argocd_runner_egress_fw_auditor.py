"""Enterprise CI/CD Runner Egress, Jenkins (8080/50000), ArgoCD & Artifact-Registry Firewall Auditor.

Standard: SLSA Level 3 / NIST SP 800-218 SSDF / OWASP CI/CD Top 10 / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CICD_JENKINS_ARGOCD_RUNNER_FW_SEC = [
    ('device_name', 'Build-plane firewall or egress proxy hostname', 'text'),
    ('runner_egress_fqdn_allowlisted', 'True when CI/CD runners enforce strict default-deny egress FQDN allowlists', 'bool'),
    ('jenkins_agent_50000_isolated', 'True when Jenkins 8080 and JNLP agent 50000 are isolated from WAN', 'bool'),
    ('argocd_gitops_cp_segmented', 'True when ArgoCD GitOps control plane is isolated to admin/control VRF', 'bool'),
    ('runner_metadata_imds_blocked', 'True when build runners are blocked from cloud IMDS and corporate subnets', 'bool'),
    ('cicd_egress_denies_logged_siem', 'True when blocked CI/CD runner egress attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('runner_egress_fqdn_allowlisted', 'CI/CD Build Runners Enforce Strict Egress FQDN Allowlists (Default Deny WAN)', 25, 'Enforce default-deny outbound firewall rules on CI/CD runners, permitting only vetted Git, package mirror, and container-registry FQDNs.'),
    ('jenkins_agent_50000_isolated', 'Jenkins Web 8080 & Inbound Agent TCP 50000 Isolated Behind HTTPS SSO/VRF', 25, 'Block direct WAN access to Jenkins 8080 and isolate JNLP agent port TCP 50000 strictly to ephemeral build-runner subnets.'),
    ('argocd_gitops_cp_segmented', 'ArgoCD API/UI & Repo-Server Segmented to Deployment-Control VRF Only', 25, 'Restrict ArgoCD API/UI behind SSO/MFA and block build runners from directly reaching production GitOps control-plane endpoints.'),
    ('runner_metadata_imds_blocked', 'Build Runners Blocked from Cloud IMDS & Internal Corporate Subnets', 15, 'Drop runner egress to cloud metadata services and internal corporate/DB subnets so poisoned dependencies cannot pivot laterally.'),
    ('cicd_egress_denies_logged_siem', 'Blocked CI/CD Runner Egress & Supply-Chain C2 Probes Logged to SIEM', 10, 'Stream all denied CI/CD runner outbound DNS/TCP attempts to SOC SIEM to catch supply-chain exfiltration beacons immediately.'),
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
        raw_items = [{'device_name': 'fw-cicd-egress-01.example.com', 'runner_egress_fqdn_allowlisted': True, 'jenkins_agent_50000_isolated': True, 'argocd_gitops_cp_segmented': True, 'runner_metadata_imds_blocked': True, 'cicd_egress_denies_logged_siem': True}, {'device_name': 'fw-legacy-build-02.example.org', 'runner_egress_fqdn_allowlisted': False, 'jenkins_agent_50000_isolated': False, 'argocd_gitops_cp_segmented': False, 'runner_metadata_imds_blocked': False, 'cicd_egress_denies_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV152B',
        "title": 'Enterprise CI/CD Runner Egress, Jenkins (8080/50000), ArgoCD & Artifact-Registry Firewall Auditor',
        "standard": 'SLSA Level 3 / NIST SP 800-218 SSDF / OWASP CI/CD Top 10 / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/cicd-jenkins-argocd-runner-fw-sec/audit")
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


@router.get("/network/cicd-jenkins-argocd-runner-fw-sec/report.md")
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
