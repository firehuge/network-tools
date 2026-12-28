"""FWV243C: AWS SSM Parameter Store Encryption & Secret Hygiene Auditor (sandbox-verified).

Audits AWS SSM Parameter Store parameters for sensitive-named parameters stored
as plaintext ``String`` instead of ``SecureString``, and ``SecureString``
parameters missing a customer-managed KMS key.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_SENSITIVE_NAME_TOKENS = ("password", "secret", "token", "api_key", "apikey", "private_key", "cred")

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("parameters_audited", "Total SSM parameters inspected", "int"),
    ("plaintext_secret_params", "Sensitive parameters stored as plaintext String", "int"),
    ("default_kms_secure_params", "SecureString parameters using default AWS KMS key", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_ssm_params_posture(
    parameters: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    plaintext_sec = 0
    default_kms = 0

    for p in parameters:
        name = str(p.get("Name") or "unnamed-param")
        ptype = str(p.get("Type") or "String")
        low = name.lower()
        if ptype != "SecureString" and any(tok in low for tok in _SENSITIVE_NAME_TOKENS):
            plaintext_sec += 1
            findings.append({
                "resource": name,
                "code": "SSM_SENSITIVE_PLAINTEXT_STRING",
                "severity": "critical",
                "detail": f"SSM parameter {name} appears sensitive but is stored as {ptype}.",
                "remediation": "Re-create the parameter as Type=SecureString encrypted with a CMK.",
            })
        elif ptype == "SecureString":
            kid = str(p.get("KeyId") or "").strip()
            if not kid or kid == "alias/aws/ssm":
                default_kms += 1
                findings.append({
                    "resource": name,
                    "code": "SSM_SECURESTRING_DEFAULT_KMS",
                    "severity": "medium",
                    "detail": f"SSM SecureString {name} uses the default AWS-managed KMS key.",
                    "remediation": "Encrypt SecureString parameters with a dedicated customer-managed KMS key.",
                })

    if plaintext_sec > 0:
        sev = "critical"
    elif default_kms > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ssm_param_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "parameters_audited": len(parameters),
        "plaintext_secret_params": plaintext_sec,
        "default_kms_secure_params": default_kms,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_ssm_from_boto3(ssm_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    params = ssm_client.describe_parameters().get("Parameters", [])
    return audit_ssm_params_posture(params, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS SSM Parameter Store Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Parameters Audited:** {report['parameters_audited']}",
        f"- **Plaintext Sensitive:** {report['plaintext_secret_params']} | **Default KMS SecureString:** {report['default_kms_secure_params']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean SSM Parameter Store posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ssm-param-perimeter/audit")
async def api_audit_ssm_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    params = payload.get("parameters") if isinstance(payload.get("parameters"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_ssm_params_posture(params, region=region))


@router.post("/network/aws-ssm-param-perimeter/audit.md")
async def ui_audit_ssm_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    params = payload.get("parameters") if isinstance(payload.get("parameters"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_ssm_params_posture(params, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
