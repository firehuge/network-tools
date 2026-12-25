"""Enterprise Network GitOps / IaC (Terraform / Ansible / Batfish) Pre-Flight & Drift Auditor.

Evaluates network automation pipelines (Terraform, Ansible, NetBox, Batfish)
for mandatory Git PR peer review & change-ticket gating before device pushes,
automated Batfish/policy pre-flight checks in CI, zero manual CLI drift,
ephemeral Vault/OIDC credentials (no hardcoded passwords), and SIEM drift alerts.
Aligned with NIST SP 800-53 CM-3 / CM-6 and SOC 2 CC8.1 Change Management.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_GITOPS = [
    ("netops_pipeline", "Enterprise network IaC / GitOps repository or automation pipeline", "text"),
    ("iac_stack", "Automation Stack (Terraform + PAN-OS, Ansible + NetBox, Batfish CI, Vault)", "text"),
    ("pr_review_and_cab_ticket_gate", "All firewall/router changes require peer-reviewed Git PR + CAB change ticket", "bool"),
    ("batfish_preflight_ci_checks", "CI runs automated Batfish/OPA reachability & policy-safety validation pre-merge", "bool"),
    ("zero_manual_cli_drift_detected", "Continuous drift reconciliation confirms zero unapproved manual CLI changes", "bool"),
    ("ephemeral_vault_oidc_no_secrets", "Runners use ephemeral Vault/OIDC creds (zero static device passwords in Git)", "bool"),
    ("pipeline_deploy_drift_siem", "Every IaC push, failed pre-flight gate and manual CLI drift event alerts SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network GitOps, IaC pre-flight & config-drift findings", "text"),
]

_DEMO_GITOPS = [
    {
        "netops_pipeline": "prod-fw-terraform-batfish-gitops",
        "iac_stack": "Terraform + Batfish CI + NetBox SoT + HashiCorp Vault OIDC",
        "pr_review_and_cab_ticket_gate": True,
        "batfish_preflight_ci_checks": True,
        "zero_manual_cli_drift_detected": True,
        "ephemeral_vault_oidc_no_secrets": True,
        "pipeline_deploy_drift_siem": True,
    },
    {
        "netops_pipeline": "ad-hoc-ansible-hardcoded-creds",
        "iac_stack": "Manual SSH Edits + Unreviewed Scripts (Static Passwords / No Pre-Flight)",
        "pr_review_and_cab_ticket_gate": False,
        "batfish_preflight_ci_checks": False,
        "zero_manual_cli_drift_detected": False,
        "ephemeral_vault_oidc_no_secrets": False,
        "pipeline_deploy_drift_siem": False,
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


def audit_net_gitops_iac_drift(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GITOPS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ephemeral_vault_oidc_no_secrets", False):
            risk += 30
            notes.append("Hardcoded static network credentials in automation repos risk full fleet takeover")
        if not item.get("pr_review_and_cab_ticket_gate", False):
            risk += 25
            notes.append("Network changes pushed without peer-reviewed Git PR or CAB change ticket")
        if not item.get("batfish_preflight_ci_checks", False):
            risk += 20
            notes.append("No automated Batfish/OPA pre-flight check to catch outage-causing rule errors")
        if not item.get("zero_manual_cli_drift_detected", False):
            risk += 15
            notes.append("Unreconciled manual CLI edits create silent config drift from Git source of truth")
        if not item.get("pipeline_deploy_drift_siem", False):
            risk += 10
            notes.append("IaC firewall deployments and manual CLI drift events not logged to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "netops_pipeline": str(item.get("netops_pipeline", "unknown")),
            "iac_stack": str(item.get("iac_stack", "unknown")),
            "pr_review_and_cab_ticket_gate": bool(item.get("pr_review_and_cab_ticket_gate", False)),
            "batfish_preflight_ci_checks": bool(item.get("batfish_preflight_ci_checks", False)),
            "zero_manual_cli_drift_detected": bool(item.get("zero_manual_cli_drift_detected", False)),
            "ephemeral_vault_oidc_no_secrets": bool(item.get("ephemeral_vault_oidc_no_secrets", False)),
            "pipeline_deploy_drift_siem": bool(item.get("pipeline_deploy_drift_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_gitops_iac_ci_policy_drift_approval_auditor",
        "standards": ["NIST SP 800-53 CM-3/CM-6", "SOC 2 CC8.1 Change Management"],
        "total_pipelines": len(results),
        "critical_pipelines": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network GitOps / IaC (Terraform / Ansible / Batfish) Pre-Flight & Drift Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IaC Pipelines Audited:** {report['total_pipelines']} ({report['critical_pipelines']} critical)",
        "",
        "| Pipeline | IaC Stack | PR+CAB | Batfish CI | Zero Drift | Vault/OIDC | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['netops_pipeline']} | {r['iac_stack']} | "
            f"{'Yes' if r['pr_review_and_cab_ticket_gate'] else 'No'} | "
            f"{'Yes' if r['batfish_preflight_ci_checks'] else 'No'} | "
            f"{'Yes' if r['zero_manual_cli_drift_detected'] else 'No'} | "
            f"{'Yes' if r['ephemeral_vault_oidc_no_secrets'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-gitops-iac-batfish-drift/audit")
async def api_audit_net_gitops(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_gitops_iac_drift(body.get("items"))


@router.post("/network/net-gitops-iac-batfish-drift.md", response_class=PlainTextResponse)
async def md_audit_net_gitops(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_gitops_iac_drift(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
