"""Network Automation, IaC/GitOps & NetDevOps Pipeline Security Auditor (NIST SP 800-53 CM-3 / CM-6 / SA-10).

Audits Ansible, Nornir, Terraform, GitLab CI / GitHub Actions, and vendor controller (DNA Center, Panorama, FortiManager)
network automation pipelines:
- Secrets injected from a vault or via OIDC workload identity, with zero hardcoded passwords or API keys.
- Pre-merge Batfish / dry-run configuration diff validation before any device push.
- Signed commits and a two-person pull-request / CAB approval gate.
- Automated configuration-drift detection and reconciliation back to the Git source of truth.
- Scoped least-privilege RBAC and short-lived ephemeral automation tokens.
- Immutable change-audit logging streamed to SIEM.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_NETDEVOPS_GITOPS = (
    ("platform", "Detected or specified network automation / GitOps platform"),
    ("netdevops_score", "Network automation, IaC/GitOps & NetDevOps pipeline security score (0-100)", "int"),
    ("netdevops_grade", "NetDevOps pipeline security letter grade (A-F)"),
    ("nist_cm3_gitops_ready", "Whether the pipeline meets the NIST SP 800-53 CM-3 configuration change control baseline", "bool"),
    ("checks", "Per-control secret injection, pre-merge validation, approval, drift & RBAC check outcomes", "list"),
    ("recommendations", "Prioritized NetDevOps pipeline hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_platform(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("ansible", "playbook", "nornir")):
        return "ansible_nornir"
    if any(k in low for k in ("terraform", "opentofu", "hcl")):
        return "terraform"
    if any(k in low for k in ("gitlab-ci", ".gitlab-ci", "github actions", "workflow")):
        return "ci_pipeline"
    if any(k in low for k in ("panorama", "fortimanager", "dna center", "catalyst center")):
        return "vendor_controller"
    return "multi_platform_netdevops"


def audit_net_automation_gitops_drift(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit a network automation / GitOps pipeline against NIST SP 800-53 CM-3 change control."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_platform(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Vault / OIDC secret injection, zero hardcoded credentials
    has_vault = bool(re.search(r"\bvault\b|\boidc\b|secrets?\s*manager|workload\s+identity|lookup\(['\"]?(hashi|aws|azure)", low))
    hardcoded = bool(
        re.search(r"(password|passwd|api[_-]?key|secret[_-]?key|token)\s*[:=]\s*['\"]?(?!\{\{|\$|vault|lookup|\{\{)[^\s'\"{}\$]{4,}", low)
    )
    if has_vault and not hardcoded:
        checks.append({"control": "vault_oidc_secret_injection", "status": "pass", "detail": "Secrets injected from vault / OIDC with no hardcoded credentials"})
    else:
        score -= 20
        checks.append({"control": "vault_oidc_secret_injection", "status": "fail", "detail": "No vault/OIDC secret injection, or hardcoded password/API key detected"})
        recs.append("Inject device credentials from a secrets vault or OIDC workload identity at runtime; remove hardcoded passwords and API keys.")

    # 2. Pre-merge Batfish / dry-run diff validation
    has_premerge = bool(re.search(r"batfish|dry-run|dry\s+run|--check|--diff|pre-merge.*(diff|validat)|plan\s+validation", low))
    if has_premerge:
        checks.append({"control": "premerge_dry_run_validation", "status": "pass", "detail": "Pre-merge Batfish / dry-run diff validation configured"})
    else:
        score -= 20
        checks.append({"control": "premerge_dry_run_validation", "status": "fail", "detail": "No pre-merge Batfish or dry-run diff validation found"})
        recs.append("Run Batfish reachability analysis and a dry-run config diff on every pull request before merging network changes.")

    # 3. Signed commits & two-person PR / CAB approval gate
    has_signed = bool(re.search(r"signed\s+commit|commit\s+-s|gpgsign|gpg\s+sign|require_signed|sigstore|gitsign", low))
    has_two_person = bool(re.search(r"two-person|two\s+person|4-eyes|four-eyes|required_approv\w*\s*[:=]?\s*[2-9]|approvals?\s*[:=]\s*[2-9]|\bcab\b|codeowners", low))
    if has_signed and has_two_person:
        checks.append({"control": "signed_commits_two_person_approval", "status": "pass", "detail": "Signed commits and two-person PR / CAB approval gate enforced"})
    else:
        score -= 15
        checks.append({"control": "signed_commits_two_person_approval", "status": "fail", "detail": "Missing signed commits and/or two-person PR / CAB approval"})
        recs.append("Require signed commits (GPG/Sigstore) and at least two independent PR reviewers or CAB approval before merge.")

    # 4. Automated drift detection & reconciliation
    has_drift = bool(re.search(r"drift[-\s]?(detection|detect|check|reconcil)|config(uration)?[-\s]drift|reconcil|compliance\s+check\s+schedule", low))
    if has_drift:
        checks.append({"control": "config_drift_detection", "status": "pass", "detail": "Automated configuration-drift detection and reconciliation configured"})
    else:
        score -= 15
        checks.append({"control": "config_drift_detection", "status": "fail", "detail": "No automated configuration-drift detection found"})
        recs.append("Schedule automated drift detection against the Git source of truth and reconcile or alert on out-of-band device changes.")

    # 5. Scoped least-privilege RBAC / ephemeral tokens
    has_rbac = bool(re.search(r"least[-\s]privilege|\brbac\b|scoped\s+(role|token|permission)|ephemeral\s+(token|credential)|short-lived\s+(token|credential)", low))
    has_admin_shared = bool(re.search(r"privilege\s*[:=]\s*(15|admin)|shared\s+admin|role\s*[:=]\s*(admin|superuser)", low))
    if has_rbac and not has_admin_shared:
        checks.append({"control": "least_privilege_rbac_ephemeral_tokens", "status": "pass", "detail": "Scoped least-privilege RBAC with ephemeral automation tokens"})
    else:
        score -= 15
        checks.append({"control": "least_privilege_rbac_ephemeral_tokens", "status": "fail", "detail": "No least-privilege RBAC, or shared/admin automation credentials detected"})
        recs.append("Give automation accounts scoped least-privilege RBAC roles and short-lived ephemeral tokens instead of shared admin credentials.")

    # 6. Immutable change-audit SIEM logging
    has_audit_log = bool(re.search(r"immutable.*(audit|log)|audit[-\s]log|siem|syslog|change[-\s]audit", low))
    if has_audit_log:
        checks.append({"control": "immutable_change_audit_siem", "status": "pass", "detail": "Immutable change-audit logging forwarded to SIEM"})
    else:
        score -= 15
        checks.append({"control": "immutable_change_audit_siem", "status": "fail", "detail": "No immutable change-audit / SIEM logging detected"})
        recs.append("Record every pipeline run, approval, and device push in an immutable audit log and forward it to the SIEM.")

    score = max(0, min(100, score))
    return {
        "platform": plat,
        "netdevops_score": score,
        "netdevops_grade": _grade(score),
        "nist_cm3_gitops_ready": score >= 80 and not hardcoded,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_net_automation_gitops_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network Automation, IaC/GitOps & NetDevOps Pipeline Security Audit (NIST SP 800-53 CM-3)",
        "",
        f"- **Platform:** `{res['platform']}`",
        f"- **NetDevOps Security Score:** **{res['netdevops_score']} / 100 ({res['netdevops_grade']})**",
        f"- **NIST CM-3 GitOps Ready:** `{'YES' if res['nist_cm3_gitops_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/netdevops-gitops-security/audit")
async def api_netdevops_gitops_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_net_automation_gitops_drift(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/netdevops-gitops-security/audit.md")
async def ui_netdevops_gitops_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_net_automation_gitops_drift(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NetDevOps GitOps Security Audit ({res['netdevops_score']}/100)")
    return Response(
        render_net_automation_gitops_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-netdevops-gitops-audit.md"'},
    )
