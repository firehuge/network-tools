"""AWS Lambda Function URL Public AuthType=NONE, CORS Wildcard & VPC Perimeter Auditor (sandbox Moto sim, FWV238D)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("function_count", "Total Lambda functions audited", "int"),
    ("public_url_no_auth_count", "Lambda Function URLs with AuthType=NONE", "int"),
    ("cors_wildcard_count", "Lambda Function URLs allowing CORS origin *", "int"),
    ("no_vpc_count", "Lambda functions without VPC subnet attachment", "int"),
    ("finding_count", "Total Lambda perimeter security findings", "int"),
    ("posture_score", "Lambda perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_lambda_url_vpc_perimeter(
    lambda_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    funcs: list[dict[str, Any]] = []
    url_cfgs: dict[str, dict[str, Any]] = {}

    if snapshot is not None:
        funcs = list(snapshot.get("Functions") or [])
        url_cfgs = dict(snapshot.get("FunctionUrlConfigs") or {})
    elif lambda_client is not None:
        funcs = list((lambda_client.list_functions() or {}).get("Functions") or [])
        for fn in funcs:
            fname = str(fn.get("FunctionName", ""))
            try:
                cfg = lambda_client.get_function_url_config(FunctionName=fname)
                url_cfgs[fname] = cfg
            except Exception:
                pass

    no_auth_cnt = 0
    cors_star_cnt = 0
    no_vpc_cnt = 0

    for fn in funcs:
        fname = str(fn.get("FunctionName", "unknown"))
        vpc = fn.get("VpcConfig") or {}
        if not (vpc.get("SubnetIds") or []):
            no_vpc_cnt += 1
            findings.append({
                "severity": "medium",
                "control": "NIST-SC-7-LAMBDA-NO-VPC",
                "detail": f"Lambda function {fname} is not attached to a private VPC subnet/security group.",
                "remediation": "Attach internal/sensitive Lambda functions to private VPC subnets with egress inspection.",
            })
        ucfg = url_cfgs.get(fname)
        if isinstance(ucfg, dict):
            if str(ucfg.get("AuthType", "")).upper() == "NONE":
                no_auth_cnt += 1
                findings.append({
                    "severity": "critical",
                    "control": "CIS-AWS-LAMBDA-URL-PUBLIC-NO-AUTH",
                    "detail": f"Lambda function {fname} exposes a public Function URL with AuthType=NONE.",
                    "remediation": "Switch Function URL AuthType to AWS_IAM or place behind CloudFront+WAF/API Gateway.",
                })
            cors = ucfg.get("Cors") or {}
            origins = cors.get("AllowOrigins") or []
            if "*" in origins:
                cors_star_cnt += 1
                findings.append({
                    "severity": "high",
                    "control": "OWASP-LAMBDA-URL-CORS-WILDCARD",
                    "detail": f"Lambda function {fname} Function URL permits wildcard CORS AllowOrigins=['*'].",
                    "remediation": "Restrict CORS AllowOrigins to explicit trusted application origins.",
                })

    deduction = sum(
        30 if f["severity"] == "critical" else 20 if f["severity"] == "high" else 10
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "function_count": len(funcs),
        "public_url_no_auth_count": no_auth_cnt,
        "cors_wildcard_count": cors_star_cnt,
        "no_vpc_count": no_vpc_cnt,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-lambda-url-vpc-perimeter-sandbox/audit")
async def api_audit_aws_lambda_url_vpc_perimeter(request: Request):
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
    return audit_aws_lambda_url_vpc_perimeter(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
