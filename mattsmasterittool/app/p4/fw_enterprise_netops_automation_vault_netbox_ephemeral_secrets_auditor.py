"""Enterprise NetOps Automation Credential Vaulting & NetBox SoT Auditor.

Evaluates network automation pipelines (Ansible AAP/AWX, Terraform, Nornir,
NetBox/Nautobot Source-of-Truth) for zero hardcoded device credentials in Git,
short-lived ephemeral SSH/API tokens brokered via HashiCorp Vault / CyberArk,
dual-approval GitOps PR gates on NetBox/Nautobot intent changes, dedicated
isolated NetOps runner VRFs, and SOC SIEM alerting on anomalous NetOps runs.
Aligned with NIST SP 800-53 IA-5 & CIS Benchmarks for Network Automation.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NETOPS_VAULT = [
    ("netops_pipeline_domain", "Enterprise NetOps automation & Source-of-Truth pipeline domain", "text"),
    ("netops_tool_stack", "NetOps Stack (NetBox/Nautobot + Ansible AAP + HashiCorp Vault + GitOps)", "text"),
    ("zero_hardcoded_git_secrets", "Zero plaintext firewall/router passwords or API keys stored in Git repos or inventories", "bool"),
    ("ephemeral_vault_device_tokens", "Ephemeral short-lived SSH certs & API tokens brokered per job via Vault/CyberArk", "bool"),
    ("sot_pr_dual_approval_enforced", "NetBox/Nautobot Source-of-Truth & playbook changes require peer-reviewed PR approval", "bool"),
    ("isolated_netops_runner_vrf", "Automation runners execute inside dedicated OOB management VRF with strict egress ACLs", "bool"),
    ("netops_job_anomaly_siem_alert", "Failed automation logins, bulk ACL wipes & out-of-window NetOps runs alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NetOps automation credential & Source-of-Truth findings", "text"),
]

_DEMO_NETOPS = [
    {
        "netops_pipeline_domain": "prod-netbox-aap-vault-gitops-pipeline",
        "netops_tool_stack": "NetBox SoT + Ansible AAP + HashiCorp Vault (Ephemeral Tokens + OOB Runner VRF)",
        "zero_hardcoded_git_secrets": True,
        "ephemeral_vault_device_tokens": True,
        "sot_pr_dual_approval_enforced": True,
        "isolated_netops_runner_vrf": True,
        "netops_job_anomaly_siem_alert": True,
    },
    {
        "netops_pipeline_domain": "legacy-shared-ansible-plaintext-vars",
        "netops_tool_stack": "Ad-Hoc Laptop Scripts (Hardcoded Enable Passwords in group_vars / No PR Review)",
        "zero_hardcoded_git_secrets": False,
        "ephemeral_vault_device_tokens": False,
        "sot_pr_dual_approval_enforced": False,
        "isolated_netops_runner_vrf": False,
        "netops_job_anomaly_siem_alert": False,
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


def audit_netops_vault_sot(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NETOPS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_hardcoded_git_secrets", False):
            risk += 30
            notes.append("Plaintext firewall/router credentials in Git repos or Ansible vars grant fleet-wide takeover if leaked")
        if not item.get("ephemeral_vault_device_tokens", False):
            risk += 25
            notes.append("Static long-lived automation service accounts create high-value lateral movement targets")
        if not item.get("sot_pr_dual_approval_enforced", False):
            risk += 20
            notes.append("Unreviewed NetBox/playbook edits allow single-actor misconfigurations or malicious ACL backdoors")
        if not item.get("isolated_netops_runner_vrf", False):
            risk += 15
            notes.append("Automation runners sharing general corporate LANs expose OOB network management plane")
        if not item.get("netops_job_anomaly_siem_alert", False):
            risk += 10
            notes.append("Out-of-window bulk NetOps pushes and auth failures are not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "netops_pipeline_domain": str(item.get("netops_pipeline_domain", "unknown")),
            "netops_tool_stack": str(item.get("netops_tool_stack", "unknown")),
            "zero_hardcoded_git_secrets": bool(item.get("zero_hardcoded_git_secrets", False)),
            "ephemeral_vault_device_tokens": bool(item.get("ephemeral_vault_device_tokens", False)),
            "sot_pr_dual_approval_enforced": bool(item.get("sot_pr_dual_approval_enforced", False)),
            "isolated_netops_runner_vrf": bool(item.get("isolated_netops_runner_vrf", False)),
            "netops_job_anomaly_siem_alert": bool(item.get("netops_job_anomaly_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_netops_automation_vault_netbox_ephemeral_secrets_auditor",
        "standards": ["NIST SP 800-53 IA-5", "CIS Network Automation Hardening"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NetOps Automation Vault & NetBox SoT Security Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NetOps Pipelines Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| NetOps Domain | Tool Stack | No Git Secrets | Vault Tokens | Dual PR | OOB Runner | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['netops_pipeline_domain']} | {r['netops_tool_stack']} | "
            f"{'Yes' if r['zero_hardcoded_git_secrets'] else 'No'} | "
            f"{'Yes' if r['ephemeral_vault_device_tokens'] else 'No'} | "
            f"{'Yes' if r['sot_pr_dual_approval_enforced'] else 'No'} | "
            f"{'Yes' if r['isolated_netops_runner_vrf'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/netops-ansible-netbox-vault-secrets-sec/audit")
async def api_audit_netops_vault(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_netops_vault_sot(body.get("items"))


@router.post("/network/netops-ansible-netbox-vault-secrets-sec.md", response_class=PlainTextResponse)
async def md_audit_netops_vault(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_netops_vault_sot(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
