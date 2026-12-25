"""Network-as-Code (Terraform/Ansible/Nornir) GitOps Drift & Secret-Free Pipeline Auditor.

Evaluates NetOps automation repositories and pipelines against NIST CM-3 and SLSA Level 3.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NETOPS_GITOPS = [
    ("pipeline_id", "NetOps repository or automation pipeline identifier", "text"),
    ("secrets_in_git_detected", "Hardcoded device keys/PSKs/passwords detected in repo", "bool"),
    ("drift_reconcile_automated", "Automated running-config vs Git golden-state drift check active", "bool"),
    ("premerge_dryrun_validated", "Pre-merge Batfish/Terraform plan validation gated in CI", "bool"),
    ("signed_commits_branch_prot", "Signed commits & 2-reviewer branch protection enforced", "bool"),
    ("score", "NetOps GitOps governance score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified NetOps pipeline gaps", "list"),
]

_SAMPLE_PIPELINES: list[dict[str, Any]] = [
    {
        "pipeline_id": "netops-terraform-edge-01",
        "secrets_in_git_detected": False,
        "drift_reconcile_automated": True,
        "premerge_dryrun_validated": True,
        "signed_commits_branch_prot": True,
    },
    {
        "pipeline_id": "netops-ansible-campus-02",
        "secrets_in_git_detected": False,
        "drift_reconcile_automated": False,
        "premerge_dryrun_validated": True,
        "signed_commits_branch_prot": False,
    },
    {
        "pipeline_id": "netops-legacy-scripts-03",
        "secrets_in_git_detected": True,
        "drift_reconcile_automated": False,
        "premerge_dryrun_validated": False,
        "signed_commits_branch_prot": False,
    },
]


def audit_netops_gitops(pipelines: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = pipelines if isinstance(pipelines, list) and pipelines else _SAMPLE_PIPELINES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, p in enumerate(items):
        pid = str(p.get("pipeline_id") or f"netops-{idx + 1}")
        secrets = bool(p.get("secrets_in_git_detected", False))
        drift = bool(p.get("drift_reconcile_automated", False))
        dryrun = bool(p.get("premerge_dryrun_validated", False))
        signed = bool(p.get("signed_commits_branch_prot", False))

        score = 100
        findings: list[str] = []

        if secrets:
            score -= 45
            findings.append("Hardcoded network credentials/PSKs detected in NetOps Git repository")
        if not drift:
            score -= 20
            findings.append("Automated running-config vs Git golden-state drift reconciliation disabled")
        if not dryrun:
            score -= 20
            findings.append("Pre-merge dry-run/Batfish policy validation missing from CI gate")
        if not signed:
            score -= 15
            findings.append("Production NetOps branch lacks signed commits and dual-review protection")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "pipeline_id": pid,
                "secrets_in_git_detected": secrets,
                "drift_reconcile_automated": drift,
                "premerge_dryrun_validated": dryrun,
                "signed_commits_branch_prot": signed,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST CM-3 / SLSA Level 3",
        "pipelines_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_netops_gitops_md(report: dict[str, Any]) -> str:
    lines = [
        "# Network-as-Code GitOps Drift & Secret-Free Pipeline Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Pipeline | Secrets in Git | Auto Drift Check | Pre-Merge Dry-Run | Signed/Protected | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['pipeline_id']} | {r['secrets_in_git_detected']} | {r['drift_reconcile_automated']} | "
            f"{r['premerge_dryrun_validated']} | {r['signed_commits_branch_prot']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/netops-gitops-drift-guard/audit")
async def api_audit_netops_gitops(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_netops_gitops(body.get("pipelines")))


@router.post("/network/netops-gitops-drift-guard/audit.md")
async def ui_audit_netops_gitops_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_netops_gitops_md(audit_netops_gitops(body.get("pipelines"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
