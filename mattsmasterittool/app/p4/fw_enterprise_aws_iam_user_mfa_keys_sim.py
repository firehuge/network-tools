"""Moto sandbox AWS IAM user MFA, active access keys, and inline policy hygiene auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("user_name", "IAM user name", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("mfa_device_count", "Assigned MFA devices", "int"),
    ("active_access_keys", "Active programmatic access keys", "int"),
    ("inline_policy_count", "Directly attached inline policies", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_iam_user_mfa_keys(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("iam", region_name=region)
    users = client.list_users().get("Users") or []
    rows: list[dict[str, Any]] = []
    for u in users:
        uname = str(u.get("UserName", ""))
        mfas = client.list_mfa_devices(UserName=uname).get("MFADevices") or []
        keys = client.list_access_keys(UserName=uname).get("AccessKeyMetadata") or []
        active_keys = [k for k in keys if str(k.get("Status", "")) == "Active"]
        inline_pols = client.list_user_policies(UserName=uname).get("PolicyNames") or []
        findings: list[str] = []
        if len(mfas) == 0:
            findings.append("IAM user has no MFA device enrolled (CIS AWS 1.10)")
        if len(active_keys) > 1:
            findings.append(f"IAM user has {len(active_keys)} active access keys (CIS AWS 1.13)")
        if len(inline_pols) > 0:
            findings.append(f"IAM user has {len(inline_pols)} inline policy(ies) instead of group/role RBAC (CIS AWS 1.15)")
        if len(mfas) == 0 and len(active_keys) > 0:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "user_name": uname,
            "verification_tier": "sandbox",
            "mfa_device_count": len(mfas),
            "active_access_keys": len(active_keys),
            "inline_policy_count": len(inline_pols),
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_iam_user_mfa_keys_sim",
        "verification_tier": "sandbox",
        "total_users": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-iam-user-mfa-keys-sim/audit")
async def api_audit_aws_iam_user_mfa_keys(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_iam_user_mfa_keys(region=region)


def register(app, T=None):
    app.include_router(router)
