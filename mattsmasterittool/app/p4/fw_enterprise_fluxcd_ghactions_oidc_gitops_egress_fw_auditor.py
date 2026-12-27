"""Enterprise FluxCD, GitHub Actions Self-Hosted Runner & OIDC-Federated GitOps Firewall Auditor.

Standard: SLSA Level 3 / NIST SP 800-218 SSDF / OWASP CI/CD-SEC-4 / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_FLUXCD_GHACTIONS_OIDC_GITOPS_FW_SEC = [
    ('device_name', 'GitOps or runner-VRF firewall hostname', 'text'),
    ('fluxcd_webhook_receiver_hmac_ip_locked', 'True when FluxCD webhook receiver enforces HMAC and Git provider CIDRs', 'bool'),
    ('self_hosted_runners_ephemeral_no_inbound', 'True when self-hosted runners block all inbound traffic in a dedicated VRF', 'bool'),
    ('gitops_controller_egress_pinned_fqdns', 'True when FluxCD and runners enforce L7 FQDN egress allowlists', 'bool'),
    ('runner_imds_and_docker_socket_isolated', 'True when runners are blocked from cloud IMDS and peer-to-peer lateral traffic', 'bool'),
    ('gitops_egress_violations_logged_siem', 'True when denied GitOps/runner egress attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('fluxcd_webhook_receiver_hmac_ip_locked', 'FluxCD Notification-Controller Webhook Receiver Enforces HMAC & Verified Git Provider CIDRs', 25, 'Restrict FluxCD webhook receivers strictly to official Git provider IP ranges with mandatory HMAC signature validation.'),
    ('self_hosted_runners_ephemeral_no_inbound', 'Self-Hosted GitHub/GitLab Runners Enforce Zero Inbound Connections & Dedicated Build VRF', 25, 'Drop all inbound traffic to self-hosted runner subnets and isolate runners from production, corporate, and AD subnets.'),
    ('gitops_controller_egress_pinned_fqdns', 'FluxCD Source-Controller & Runners Egress-Pinned Strictly to Approved Git/OCI/OIDC FQDNs', 25, 'Enforce L7 FQDN egress allowlists permitting only vetted Git repos, OCI registries, and OIDC issuers from GitOps subnets.'),
    ('runner_imds_and_docker_socket_isolated', 'Runner Subnets Blocked from Cloud IMDS & Peer-to-Peer Lateral Runner Traffic', 15, 'Block horizontal runner-to-runner traffic and cloud metadata service IPs so a compromised workflow cannot pivot across jobs.'),
    ('gitops_egress_violations_logged_siem', 'Denied GitOps & Runner Egress Attempts Logged to SOC SIEM with Job Correlation', 10, 'Log all blocked outbound DNS/TLS attempts from runner and FluxCD subnets to SOC SIEM for supply-chain C2 detection.'),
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
        raw_items = [{'device_name': 'fw-gitops-vrf-01.example.com', 'fluxcd_webhook_receiver_hmac_ip_locked': True, 'self_hosted_runners_ephemeral_no_inbound': True, 'gitops_controller_egress_pinned_fqdns': True, 'runner_imds_and_docker_socket_isolated': True, 'gitops_egress_violations_logged_siem': True}, {'device_name': 'fw-legacy-gitops-02.example.org', 'fluxcd_webhook_receiver_hmac_ip_locked': False, 'self_hosted_runners_ephemeral_no_inbound': False, 'gitops_controller_egress_pinned_fqdns': False, 'runner_imds_and_docker_socket_isolated': False, 'gitops_egress_violations_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV157B',
        "title": 'Enterprise FluxCD, GitHub Actions Self-Hosted Runner & OIDC-Federated GitOps Firewall Auditor',
        "standard": 'SLSA Level 3 / NIST SP 800-218 SSDF / OWASP CI/CD-SEC-4 / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/fluxcd-ghactions-oidc-gitops-fw-sec/audit")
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


@router.get("/network/fluxcd-ghactions-oidc-gitops-fw-sec/report.md")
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
