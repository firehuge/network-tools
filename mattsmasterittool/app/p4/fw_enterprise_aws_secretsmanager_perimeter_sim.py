"""FWV240B: AWS Secrets Manager Perimeter, KMS & Rotation Posture Auditor (sandbox-verified).

Audits AWS Secrets Manager secrets for disabled automatic rotation, missing
customer-managed KMS keys, wildcard resource-policy principals, and missing
``aws:SecureTransport`` TLS enforcement.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("secrets_audited", "Total Secrets Manager secrets inspected", "int"),
    ("unrotated_secrets", "Secrets without automatic rotation enabled", "int"),
    ("non_cmk_secrets", "Secrets not encrypted with a customer-managed KMS key", "int"),
    ("wildcard_policy_secrets", "Secrets with wildcard resource policy principal", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _policy_has_wildcard_or_no_tls(policy_doc: dict[str, Any]) -> tuple[bool, bool]:
    wildcard = False
    missing_tls = False
    stmts = policy_doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if not isinstance(st, dict):
            continue
        effect = str(st.get("Effect") or "").lower()
        principal = st.get("Principal")
        if effect == "allow":
            if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                wildcard = True
            cond = st.get("Condition") or {}
            bool_cond = cond.get("Bool") if isinstance(cond, dict) else None
            if not (isinstance(bool_cond, dict) and str(bool_cond.get("aws:SecureTransport", "")).lower() == "true"):
                missing_tls = True
    return wildcard, missing_tls


def audit_secretsmanager_posture(
    secrets: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unrotated = 0
    non_cmk = 0
    wildcard_pol = 0

    for sec in secrets:
        name = str(sec.get("Name") or "unnamed-secret")
        if not bool(sec.get("RotationEnabled")):
            unrotated += 1
            findings.append({
                "secret": name,
                "code": "SM_ROTATION_DISABLED",
                "severity": "medium",
                "detail": f"Secret {name} does not have automatic rotation enabled.",
                "remediation": "Enable automatic rotation via a Lambda rotation function.",
            })
        kms_id = str(sec.get("KmsKeyId") or "").strip()
        if not kms_id or kms_id == "alias/aws/secretsmanager":
            non_cmk += 1
            findings.append({
                "secret": name,
                "code": "SM_NO_CUSTOMER_KMS",
                "severity": "medium",
                "detail": f"Secret {name} uses the default AWS-managed key instead of a CMK.",
                "remediation": "Encrypt the secret with a dedicated customer-managed KMS key.",
            })
        raw_pol = sec.get("ResourcePolicy")
        if raw_pol:
            doc = json.loads(raw_pol) if isinstance(raw_pol, str) else raw_pol
            if isinstance(doc, dict):
                wc, no_tls = _policy_has_wildcard_or_no_tls(doc)
                if wc:
                    wildcard_pol += 1
                    findings.append({
                        "secret": name,
                        "code": "SM_WILDCARD_PRINCIPAL",
                        "severity": "critical",
                        "detail": f"Secret {name} resource policy allows wildcard principal '*'.",
                        "remediation": "Restrict resource policy principals to explicit IAM roles.",
                    })
                if no_tls:
                    findings.append({
                        "secret": name,
                        "code": "SM_POLICY_NO_TLS_CONDITION",
                        "severity": "high",
                        "detail": f"Secret {name} Allow policy statement lacks aws:SecureTransport=true.",
                        "remediation": "Require aws:SecureTransport=true in the secret resource policy.",
                    })

    if wildcard_pol > 0:
        sev = "critical"
    elif any(f["severity"] == "high" for f in findings):
        sev = "high"
    elif findings:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_secretsmanager_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "secrets_audited": len(secrets),
        "unrotated_secrets": unrotated,
        "non_cmk_secrets": non_cmk,
        "wildcard_policy_secrets": wildcard_pol,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_secretsmanager_from_boto3(sm_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for sec in sm_client.list_secrets().get("SecretList", []):
        item = dict(sec)
        try:
            pol_resp = sm_client.get_resource_policy(SecretId=sec["ARN"])
            if pol_resp.get("ResourcePolicy"):
                item["ResourcePolicy"] = pol_resp["ResourcePolicy"]
        except Exception:
            pass
        rows.append(item)
    return audit_secretsmanager_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Secrets Manager Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Secrets Audited:** {report['secrets_audited']}",
        f"- **Unrotated:** {report['unrotated_secrets']} | **Non-CMK:** {report['non_cmk_secrets']} | **Wildcard Policy:** {report['wildcard_policy_secrets']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Secrets Manager perimeter posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['secret']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-secretsmanager-perimeter/audit")
async def api_audit_sm_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    secrets = payload.get("secrets") if isinstance(payload.get("secrets"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_secretsmanager_posture(secrets, region=region))


@router.post("/network/aws-secretsmanager-perimeter/audit.md")
async def ui_audit_sm_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    secrets = payload.get("secrets") if isinstance(payload.get("secrets"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_secretsmanager_posture(secrets, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
