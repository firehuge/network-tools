"""Self-Hosted CI/CD Runner & Artifact Signing Network Perimeter Auditor.

Evaluates self-hosted GitHub Actions, GitLab, and Jenkins build runners for
ephemeral single-job isolation, strict FQDN egress allowlists, blocked lateral
access to prod/IMDS, private HSM/KMS signing endpoints, and SIEM egress alerts.
Aligned with NIST SP 800-218 (SSDF), SLSA Level 3, and OWASP CI/CD Top 10.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CICD_SIGN = [
    ("runner_pool", "Self-hosted CI/CD runner pool or build VPC name", "text"),
    ("cicd_platform", "Platform (GitHub ARC, GitLab K8s Runner, Jenkins Ephemeral)", "text"),
    ("ephemeral_single_job_vm", "Runners are ephemeral single-job VMs/pods destroyed after each build", "bool"),
    ("fqdn_egress_allowlist_locked", "Build egress firewall allows only approved Git & package-registry FQDNs", "bool"),
    ("prod_imds_lateral_blocked", "Runners blocked from reaching production subnets and cloud IMDSv1", "bool"),
    ("private_kms_hsm_signing", "Artifact/code signing uses private KMS/HSM endpoints with OIDC short tokens", "bool"),
    ("build_egress_anomalies_siem", "Blocked build-time outbound connections alerted in SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified CI/CD runner & signing perimeter findings", "text"),
]

_DEMO_CICD = [
    {
        "runner_pool": "prod-gh-arc-ephemeral-slsa3",
        "cicd_platform": "GitHub Actions ARC + AWS KMS Signing",
        "ephemeral_single_job_vm": True,
        "fqdn_egress_allowlist_locked": True,
        "prod_imds_lateral_blocked": True,
        "private_kms_hsm_signing": True,
        "build_egress_anomalies_siem": True,
    },
    {
        "runner_pool": "legacy-persistent-jenkins-prod-lan",
        "cicd_platform": "Persistent Jenkins VM on Prod LAN",
        "ephemeral_single_job_vm": False,
        "fqdn_egress_allowlist_locked": False,
        "prod_imds_lateral_blocked": False,
        "private_kms_hsm_signing": False,
        "build_egress_anomalies_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_cicd_runner_signing_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CICD
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ephemeral_single_job_vm", False):
            risk += 25
            notes.append("Persistent shared CI/CD runners allow cross-job secret contamination")
        if not item.get("fqdn_egress_allowlist_locked", False):
            risk += 25
            notes.append("Build runners have unrestricted outbound internet egress (exfil/C2 risk)")
        if not item.get("prod_imds_lateral_blocked", False):
            risk += 20
            notes.append("Build subnet can pivot laterally into production or cloud IMDSv1")
        if not item.get("private_kms_hsm_signing", False):
            risk += 15
            notes.append("Code signing keys stored on runner disk instead of private KMS/HSM")
        if not item.get("build_egress_anomalies_siem", False):
            risk += 15
            notes.append("Anomalous build-time outbound denies not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "runner_pool": str(item.get("runner_pool", "unknown")),
            "cicd_platform": str(item.get("cicd_platform", "unknown")),
            "ephemeral_single_job_vm": bool(item.get("ephemeral_single_job_vm", False)),
            "fqdn_egress_allowlist_locked": bool(item.get("fqdn_egress_allowlist_locked", False)),
            "prod_imds_lateral_blocked": bool(item.get("prod_imds_lateral_blocked", False)),
            "private_kms_hsm_signing": bool(item.get("private_kms_hsm_signing", False)),
            "build_egress_anomalies_siem": bool(item.get("build_egress_anomalies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ci_cd_github_gitlab_runner_network_egress_auditor",
        "standards": ["NIST SP 800-218 (SSDF)", "SLSA Level 3", "OWASP CI/CD Top 10"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Self-Hosted CI/CD Runner & Artifact Signing Network Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Runner Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| Runner Pool | Platform | Ephemeral | FQDN Egress | Block Prod | KMS Sign | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['runner_pool']} | {r['cicd_platform']} | "
            f"{'Yes' if r['ephemeral_single_job_vm'] else 'No'} | "
            f"{'Yes' if r['fqdn_egress_allowlist_locked'] else 'No'} | "
            f"{'Yes' if r['prod_imds_lateral_blocked'] else 'No'} | "
            f"{'Yes' if r['private_kms_hsm_signing'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/selfhosted-cicd-runner-signing-perimeter/audit")
async def api_audit_cicd_sign(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cicd_runner_signing_perimeter(body.get("items"))


@router.post("/network/selfhosted-cicd-runner-signing-perimeter.md", response_class=PlainTextResponse)
async def md_audit_cicd_sign(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cicd_runner_signing_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
