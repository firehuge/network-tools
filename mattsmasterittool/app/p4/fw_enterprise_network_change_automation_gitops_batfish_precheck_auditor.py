"""Enterprise Firewall/Network GitOps Change Automation & Batfish Pre-Check Auditor.

Evaluates NetSecOps change pipelines (Terraform/Ansible + Panorama/FortiManager
+ Batfish/Forward Networks) for 100% peer-reviewed GitOps PR-driven rule pushes
(zero untracked manual CLI/GUI edits), pre-commit Batfish reachability/compliance
simulation blocking risky any/any rules, automated rollback snapshots, <15m
config-drift detection, and SIEM unauthorized-change alerting.
Aligned with NIST SP 800-53 CM-3 / CM-4 & Enterprise NetSecOps Best Practices.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NETOPS_GITOPS = [
    ("netops_pipeline_name", "Enterprise firewall/network change-automation pipeline or Panorama/FMG domain", "text"),
    ("automation_stack", "NetSecOps Stack (GitOps Terraform/Ansible + Batfish/Forward + Panorama/FMG)", "text"),
    ("gitops_pr_peer_review_only", "100% of prod firewall/router changes deployed via peer-reviewed GitOps PRs (zero manual CLI)", "bool"),
    ("batfish_precommit_sim_enforced", "Automated pre-deploy Batfish/digital-twin simulation blocks risky any/any & loops", "bool"),
    ("signed_ticket_auto_rollback", "Every push linked to approved change ticket with automated pre-change rollback snapshot", "bool"),
    ("continuous_drift_check_15m", "Continuous config-drift polling detects out-of-band firewall edits within 15 minutes", "bool"),
    ("unapproved_change_drift_siem", "Out-of-band CLI/GUI edits and failed compliance gates alert SOC/NetOps via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NetSecOps GitOps change-automation & pre-check findings", "text"),
]

_DEMO_NETOPS = [
    {
        "netops_pipeline_name": "prod-panorama-terraform-batfish-gitops",
        "automation_stack": "GitHub Actions + Terraform Panorama + Batfish Pre-Check + Auto-Rollback",
        "gitops_pr_peer_review_only": True,
        "batfish_precommit_sim_enforced": True,
        "signed_ticket_auto_rollback": True,
        "continuous_drift_check_15m": True,
        "unapproved_change_drift_siem": True,
    },
    {
        "netops_pipeline_name": "legacy-manual-gui-ad-hoc-fw-edits",
        "automation_stack": "Manual Ad-Hoc Firewall GUI/CLI Edits (No Peer Review / No Sim / No Drift Alerts)",
        "gitops_pr_peer_review_only": False,
        "batfish_precommit_sim_enforced": False,
        "signed_ticket_auto_rollback": False,
        "continuous_drift_check_15m": False,
        "unapproved_change_drift_siem": False,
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


def audit_netops_gitops_batfish_change(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NETOPS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("gitops_pr_peer_review_only", False):
            risk += 30
            notes.append("Unreviewed manual CLI/GUI firewall edits cause outages and silent security regressions")
        if not item.get("batfish_precommit_sim_enforced", False):
            risk += 25
            notes.append("Missing automated pre-deploy simulation fails to catch shadow rules, loops & any/any exposure")
        if not item.get("signed_ticket_auto_rollback", False):
            risk += 20
            notes.append("Missing automated rollback snapshots prolongs recovery from bad routing/firewall pushes")
        if not item.get("continuous_drift_check_15m", False):
            risk += 15
            notes.append("No continuous drift detection lets rogue out-of-band rules persist undetected for months")
        if not item.get("unapproved_change_drift_siem", False):
            risk += 10
            notes.append("Unauthorized out-of-band firewall edits not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "netops_pipeline_name": str(item.get("netops_pipeline_name", "unknown")),
            "automation_stack": str(item.get("automation_stack", "unknown")),
            "gitops_pr_peer_review_only": bool(item.get("gitops_pr_peer_review_only", False)),
            "batfish_precommit_sim_enforced": bool(item.get("batfish_precommit_sim_enforced", False)),
            "signed_ticket_auto_rollback": bool(item.get("signed_ticket_auto_rollback", False)),
            "continuous_drift_check_15m": bool(item.get("continuous_drift_check_15m", False)),
            "unapproved_change_drift_siem": bool(item.get("unapproved_change_drift_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_change_automation_gitops_batfish_precheck_auditor",
        "standards": ["NIST SP 800-53 CM-3/CM-4", "Enterprise NetSecOps GitOps Standard"],
        "total_pipelines": len(results),
        "critical_pipelines": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall/Network GitOps Change Automation & Batfish Pre-Check Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Pipelines Audited:** {report['total_pipelines']} ({report['critical_pipelines']} critical)",
        "",
        "| Pipeline | Stack | GitOps PR | Batfish Sim | Auto-Rollback | 15m Drift | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['netops_pipeline_name']} | {r['automation_stack']} | "
            f"{'Yes' if r['gitops_pr_peer_review_only'] else 'No'} | "
            f"{'Yes' if r['batfish_precommit_sim_enforced'] else 'No'} | "
            f"{'Yes' if r['signed_ticket_auto_rollback'] else 'No'} | "
            f"{'Yes' if r['continuous_drift_check_15m'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/netops-gitops-batfish-change-sec/audit")
async def api_audit_netops_gitops(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_netops_gitops_batfish_change(body.get("items"))


@router.post("/network/netops-gitops-batfish-change-sec.md", response_class=PlainTextResponse)
async def md_audit_netops_gitops(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_netops_gitops_batfish_change(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
