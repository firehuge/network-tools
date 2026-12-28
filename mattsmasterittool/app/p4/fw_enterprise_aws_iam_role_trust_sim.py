"""Moto sandbox AWS IAM role AssumeRole trust policy wildcard and confused-deputy auditor."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("role_name", "IAM role name", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("wildcard_principal", "Trust policy permits wildcard Principal *", "bool"),
    ("cross_account_without_external_id", "Cross-account AWS principal without sts:ExternalId", "bool"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def _parse_trust(doc: Any) -> dict[str, Any]:
    if isinstance(doc, dict):
        return doc
    try:
        return json.loads(str(doc))
    except Exception:
        return {}


def audit_aws_iam_role_trust(
    region: str = "us-east-1",
    account_id: str = "123456789012",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("iam", region_name=region)
    roles = client.list_roles().get("Roles") or []
    rows: list[dict[str, Any]] = []
    for r in roles:
        rname = str(r.get("RoleName", ""))
        trust = _parse_trust(r.get("AssumeRolePolicyDocument"))
        wildcard = False
        cross_no_ext = False
        findings: list[str] = []
        for stmt in trust.get("Statement") or []:
            if str(stmt.get("Effect", "")) != "Allow":
                continue
            princ = stmt.get("Principal")
            cond = stmt.get("Condition") or {}
            has_ext_id = any(
                isinstance(v, dict) and "sts:ExternalId" in v for v in cond.values()
            )
            aws_vals: list[str] = []
            if princ == "*":
                wildcard = True
            elif isinstance(princ, dict):
                ap = princ.get("AWS")
                if isinstance(ap, str):
                    aws_vals.append(ap)
                elif isinstance(ap, list):
                    aws_vals.extend(str(x) for x in ap)
                if princ.get("Service") == "*":
                    wildcard = True
            for val in aws_vals:
                if val == "*" or val.endswith(":*"):
                    wildcard = True
                elif f":{account_id}:" not in val and val.startswith("arn:aws:iam::") and not has_ext_id:
                    cross_no_ext = True
        if wildcard:
            findings.append("IAM role trust policy allows wildcard Principal '*' to assume role")
        if cross_no_ext:
            findings.append("Cross-account IAM trust lacks sts:ExternalId condition (confused-deputy risk)")
        if wildcard:
            risk = "high"
        elif cross_no_ext:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "role_name": rname,
            "verification_tier": "sandbox",
            "wildcard_principal": wildcard,
            "cross_account_without_external_id": cross_no_ext,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_iam_role_trust_sim",
        "verification_tier": "sandbox",
        "total_roles": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-iam-role-trust-sim/audit")
async def api_audit_aws_iam_role_trust(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    acct = str(payload.get("account_id", "123456789012")) if isinstance(payload, dict) else "123456789012"
    return audit_aws_iam_role_trust(region=region, account_id=acct)


def register(app, T=None):
    app.include_router(router)
