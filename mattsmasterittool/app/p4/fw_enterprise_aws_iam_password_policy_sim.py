"""Moto sandbox AWS IAM account credential policy (CIS 1.8/1.9 & NIST SP 800-63B) auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("policy_present", "Whether an IAM account policy exists", "bool"),
    ("verification_tier", "Verification tier", "text"),
    ("min_length", "Minimum credential length", "int"),
    ("require_symbols", "Requires symbols", "bool"),
    ("require_numbers", "Requires numbers", "bool"),
    ("require_uppercase", "Requires uppercase characters", "bool"),
    ("require_lowercase", "Requires lowercase characters", "bool"),
    ("max_age_days", "Maximum credential age in days", "int"),
    ("reuse_prevention", "Credential reuse history depth", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_iam_password_policy(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("iam", region_name=region)
    policy_present = False
    pol: dict[str, Any] = {}
    try:
        resp = client.get_account_password_policy()
        pol = resp.get("PasswordPolicy") or {}
        policy_present = bool(pol)
    except Exception:
        policy_present = False

    min_len = int(pol.get("MinimumPasswordLength", 0) or 0)
    req_sym = bool(pol.get("RequireSymbols", False))
    req_num = bool(pol.get("RequireNumbers", False))
    req_up = bool(pol.get("RequireUppercaseCharacters", False))
    req_low = bool(pol.get("RequireLowercaseCharacters", False))
    max_age = int(pol.get("MaxPasswordAge", 0) or 0)
    reuse = int(pol.get("PasswordReusePrevention", 0) or 0)

    findings: list[str] = []
    if not policy_present:
        findings.append("No custom IAM account credential policy configured")
    else:
        if min_len < 14:
            findings.append(f"Minimum length {min_len} is below CIS AWS Benchmark 1.8 (>=14)")
        if not (req_sym and req_num and req_up and req_low):
            findings.append("Character-class complexity requirements are incomplete")
        if max_age == 0 or max_age > 90:
            findings.append(f"Maximum age ({max_age or 'unset'} days) exceeds 90-day rotation target")
        if reuse < 24:
            findings.append(f"Reuse prevention depth ({reuse}) is below CIS AWS Benchmark 1.9 (>=24)")

    if not policy_present or min_len < 12:
        risk = "high"
    elif findings:
        risk = "medium"
    else:
        risk = "low"

    row = {
        "policy_present": policy_present,
        "verification_tier": "sandbox",
        "min_length": min_len,
        "require_symbols": req_sym,
        "require_numbers": req_num,
        "require_uppercase": req_up,
        "require_lowercase": req_low,
        "max_age_days": max_age,
        "reuse_prevention": reuse,
        "risk_level": risk,
        "findings": findings,
    }
    return {
        "module": "fw_enterprise_aws_iam_password_policy_sim",
        "verification_tier": "sandbox",
        "high_risk_count": 1 if risk == "high" else 0,
        "rows": [row],
    }


@router.post("/api/v1/network/aws-iam-password-policy-sim/audit")
async def api_audit_aws_iam_password_policy(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_iam_password_policy(region=region)


def register(app, T=None):
    app.include_router(router)
