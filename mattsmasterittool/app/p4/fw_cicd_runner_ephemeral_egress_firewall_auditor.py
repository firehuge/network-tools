"""CI/CD Build Runner Egress Firewall & Supply-Chain Network Auditor.

Evaluates GitHub Actions, GitLab, and Jenkins self-hosted runners for ephemeral
VPC isolation, default-deny FQDN egress allowlists (blocking exfil C2), zero
lateral access to production/secrets from PR runners, private HSM signing, and
per-job DNS/TLS egress telemetry.
Aligned with SLSA Level 3, NIST SSDF SP 800-218, and CISA Supply Chain Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CICD_NET = [
    ("runner_pool", "CI/CD build runner pool name", "text"),
    ("ci_platform", "CI/CD platform (GitHub Actions, GitLab, Jenkins)", "text"),
    ("ephemeral_isolated_vpc", "Runners are ephemeral single-job VMs in isolated VPC", "bool"),
    ("egress_fqdn_allowlist", "Default-deny egress with explicit package-registry FQDN allowlist", "bool"),
    ("pr_prod_lateral_blocked", "Untrusted PR runners blocked from prod networks and secrets vaults", "bool"),
    ("private_signing_hsm", "Artifact-signing HSM/KMS reachable only via PrivateLink", "bool"),
    ("per_job_egress_logged", "DNS and TLS SNI egress logged per CI job to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified CI/CD runner network findings", "text"),
]

_DEMO_RUNNERS = [
    {
        "runner_pool": "prod-release-gha-ephemeral",
        "ci_platform": "GitHub Actions ARC",
        "ephemeral_isolated_vpc": True,
        "egress_fqdn_allowlist": True,
        "pr_prod_lateral_blocked": True,
        "private_signing_hsm": True,
        "per_job_egress_logged": True,
    },
    {
        "runner_pool": "legacy-jenkins-shared-vm",
        "ci_platform": "Jenkins Persistent Node",
        "ephemeral_isolated_vpc": False,
        "egress_fqdn_allowlist": False,
        "pr_prod_lateral_blocked": False,
        "private_signing_hsm": False,
        "per_job_egress_logged": False,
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


def audit_cicd_runner_egress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_RUNNERS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ephemeral_isolated_vpc", False):
            risk += 20
            notes.append("Persistent shared runner risks cross-build credential poisoning")
        if not item.get("egress_fqdn_allowlist", False):
            risk += 30
            notes.append("Unrestricted internet egress allows supply-chain secret exfiltration")
        if not item.get("pr_prod_lateral_blocked", False):
            risk += 25
            notes.append("PR build runners can reach production subnets or secrets vaults")
        if not item.get("private_signing_hsm", False):
            risk += 15
            notes.append("Artifact signing keys not isolated behind PrivateLink HSM")
        if not item.get("per_job_egress_logged", False):
            risk += 10
            notes.append("Missing per-job DNS/SNI egress telemetry to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "runner_pool": str(item.get("runner_pool", "unknown")),
            "ci_platform": str(item.get("ci_platform", "unknown")),
            "ephemeral_isolated_vpc": bool(item.get("ephemeral_isolated_vpc", False)),
            "egress_fqdn_allowlist": bool(item.get("egress_fqdn_allowlist", False)),
            "pr_prod_lateral_blocked": bool(item.get("pr_prod_lateral_blocked", False)),
            "private_signing_hsm": bool(item.get("private_signing_hsm", False)),
            "per_job_egress_logged": bool(item.get("per_job_egress_logged", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cicd_runner_ephemeral_egress_firewall_auditor",
        "standards": ["SLSA Level 3", "NIST SSDF SP 800-218", "CISA Supply Chain"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# CI/CD Build Runner Egress Firewall & Supply-Chain Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Runner Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| Runner Pool | Platform | Ephemeral | FQDN Allow | No Prod Lateral | Private HSM | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['runner_pool']} | {r['ci_platform']} | "
            f"{'Yes' if r['ephemeral_isolated_vpc'] else 'No'} | "
            f"{'Yes' if r['egress_fqdn_allowlist'] else 'No'} | "
            f"{'Yes' if r['pr_prod_lateral_blocked'] else 'No'} | "
            f"{'Yes' if r['private_signing_hsm'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cicd-runner-egress-firewall/audit")
async def api_audit_cicd_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cicd_runner_egress(body.get("items"))


@router.post("/network/cicd-runner-egress-firewall.md", response_class=PlainTextResponse)
async def md_audit_cicd_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cicd_runner_egress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
