"""Moto sandbox AWS Lambda runtime EOL, X-Ray tracing, and wildcard resource policy auditor."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("function_name", "Lambda function name", "text"),
    ("runtime", "Configured Lambda runtime", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("runtime_eol", "Whether runtime is EOL/deprecated", "bool"),
    ("tracing_mode", "X-Ray tracing mode", "text"),
    ("wildcard_policy", "Whether resource policy allows Principal *", "bool"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_EOL_RUNTIMES = {
    "python3.6",
    "python3.7",
    "python3.8",
    "nodejs12.x",
    "nodejs14.x",
    "nodejs16.x",
    "ruby2.7",
    "dotnetcore3.1",
    "java8",
    "go1.x",
}


def _has_wildcard_principal(policy_str: str) -> bool:
    try:
        doc = json.loads(policy_str)
    except Exception:
        return False
    for stmt in doc.get("Statement") or []:
        if str(stmt.get("Effect", "")) != "Allow":
            continue
        princ = stmt.get("Principal")
        if princ == "*":
            return True
        if isinstance(princ, dict) and (princ.get("AWS") == "*" or princ.get("Service") == "*"):
            return True
    return False


def audit_aws_lambda_runtime_policy(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("lambda", region_name=region)
    fns = client.list_functions().get("Functions") or []
    rows: list[dict[str, Any]] = []
    for fn in fns:
        fname = str(fn.get("FunctionName", ""))
        runtime = str(fn.get("Runtime", "unknown"))
        tracing = str((fn.get("TracingConfig") or {}).get("Mode", "PassThrough"))
        is_eol = runtime.lower() in _EOL_RUNTIMES
        wildcard = False
        try:
            pol_raw = client.get_policy(FunctionName=fname).get("Policy", "")
            wildcard = _has_wildcard_principal(str(pol_raw))
        except Exception:
            wildcard = False
        findings: list[str] = []
        if is_eol:
            findings.append(f"Lambda runtime {runtime} is end-of-life and no longer receives security patches")
        if wildcard:
            findings.append("Lambda resource policy permits wildcard Principal '*' invocation")
        if tracing != "Active":
            findings.append(f"X-Ray active tracing disabled (mode={tracing})")
        if wildcard or is_eol:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "function_name": fname,
            "runtime": runtime,
            "verification_tier": "sandbox",
            "runtime_eol": is_eol,
            "tracing_mode": tracing,
            "wildcard_policy": wildcard,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_lambda_runtime_policy_sim",
        "verification_tier": "sandbox",
        "total_functions": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-lambda-runtime-policy-sim/audit")
async def api_audit_aws_lambda_runtime_policy(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_lambda_runtime_policy(region=region)


def register(app, T=None):
    app.include_router(router)
