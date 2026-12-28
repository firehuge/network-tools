"""AWS ECR Repository Policy Wildcard, Tag Immutability & Scan-on-Push Perimeter Auditor (sandbox Moto sim, FWV238C)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("repository_count", "Total ECR repositories audited", "int"),
    ("mutable_tag_count", "Repositories with MUTABLE image tags", "int"),
    ("scan_disabled_count", "Repositories without scanOnPush enabled", "int"),
    ("wildcard_policy_count", "Repositories with unrestricted Principal=* policy", "int"),
    ("finding_count", "Total ECR supply-chain perimeter findings", "int"),
    ("posture_score", "ECR perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def _ecr_policy_is_wildcard(policy_str: str | None) -> bool:
    if not policy_str:
        return False
    try:
        doc = json.loads(policy_str)
    except Exception:
        return False
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        prin = st.get("Principal")
        cond = st.get("Condition") or {}
        is_star = prin == "*" or (isinstance(prin, dict) and (prin.get("AWS") == "*" or prin.get("AWS") == ["*"]))
        if is_star and not cond:
            return True
    return False


def audit_aws_ecr_policy_immutability(
    ecr_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    repos: list[dict[str, Any]] = []
    policies: dict[str, str | None] = {}

    if snapshot is not None:
        repos = list(snapshot.get("Repositories") or [])
        policies = dict(snapshot.get("Policies") or {})
    elif ecr_client is not None:
        repos = list((ecr_client.describe_repositories() or {}).get("repositories") or [])
        for r in repos:
            rname = str(r.get("repositoryName", ""))
            try:
                pol = ecr_client.get_repository_policy(repositoryName=rname)
                policies[rname] = pol.get("policyText")
            except Exception:
                policies[rname] = None

    mutable_cnt = 0
    scan_off = 0
    wildcard_cnt = 0

    for r in repos:
        rname = str(r.get("repositoryName", "unknown"))
        if str(r.get("imageTagMutability", "MUTABLE")).upper() != "IMMUTABLE":
            mutable_cnt += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SI-7-ECR-MUTABLE-TAGS",
                "detail": f"ECR repository {rname} allows MUTABLE image tags (tag overwrite risk).",
                "remediation": "Set imageTagMutability=IMMUTABLE to prevent image tag tampering.",
            })
        scan_cfg = r.get("imageScanningConfiguration") or {}
        if not bool(scan_cfg.get("scanOnPush", False)):
            scan_off += 1
            findings.append({
                "severity": "medium",
                "control": "NIST-RA-5-ECR-SCAN-ON-PUSH-DISABLED",
                "detail": f"ECR repository {rname} has imageScanningConfiguration.scanOnPush disabled.",
                "remediation": "Enable scanOnPush or Inspector continuous ECR scanning.",
            })
        if _ecr_policy_is_wildcard(policies.get(rname)):
            wildcard_cnt += 1
            findings.append({
                "severity": "critical",
                "control": "CIS-AWS-ECR-WILDCARD-POLICY",
                "detail": f"ECR repository {rname} policy allows Principal=* without Condition restrictions.",
                "remediation": "Restrict ECR repository policy to explicit AWS accounts or aws:PrincipalOrgID.",
            })

    deduction = sum(
        30 if f["severity"] == "critical" else 20 if f["severity"] == "high" else 10
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "repository_count": len(repos),
        "mutable_tag_count": mutable_cnt,
        "scan_disabled_count": scan_off,
        "wildcard_policy_count": wildcard_cnt,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-ecr-policy-immutability-sandbox/audit")
async def api_audit_aws_ecr_policy_immutability(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    region = str(payload.get("region") or "us-east-1")
    snapshot = payload.get("snapshot") if isinstance(payload.get("snapshot"), dict) else {}
    return audit_aws_ecr_policy_immutability(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
