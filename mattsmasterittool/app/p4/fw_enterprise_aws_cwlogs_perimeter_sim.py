"""FWV240C: AWS CloudWatch Logs Encryption, Retention & Policy Perimeter Auditor (sandbox-verified).

Audits CloudWatch Logs log groups for missing KMS CMK encryption, unset or
short retention (< 90 days), and wildcard resource policies.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("log_groups_audited", "Total CloudWatch Log groups inspected", "int"),
    ("unencrypted_groups", "Log groups without KMS CMK encryption", "int"),
    ("retention_gap_groups", "Log groups with unset or < 90 day retention", "int"),
    ("wildcard_policies", "Resource policies with wildcard principals", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_cwlogs_posture(
    log_groups: list[dict[str, Any]],
    resource_policies: list[dict[str, Any]] | None = None,
    region: str = "us-east-1",
    min_retention_days: int = 90,
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unencrypted = 0
    retention_gaps = 0
    wildcard_pols = 0

    for lg in log_groups:
        name = str(lg.get("logGroupName") or "unnamed-log-group")
        if not str(lg.get("kmsKeyId") or "").strip():
            unencrypted += 1
            findings.append({
                "resource": name,
                "code": "CWLOGS_NO_KMS_ENCRYPTION",
                "severity": "high",
                "detail": f"Log group {name} is not encrypted with a KMS CMK.",
                "remediation": "Associate a customer-managed KMS key with the CloudWatch log group.",
            })
        ret = lg.get("retentionInDays")
        if ret is None or int(ret) < min_retention_days:
            retention_gaps += 1
            findings.append({
                "resource": name,
                "code": "CWLOGS_RETENTION_GAP",
                "severity": "medium",
                "detail": f"Log group {name} retention is {ret!r} (minimum {min_retention_days} days).",
                "remediation": f"Set retentionInDays to at least {min_retention_days} days.",
            })

    for rp in (resource_policies or []):
        pname = str(rp.get("policyName") or "unnamed-policy")
        raw = rp.get("policyDocument")
        doc = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(doc, dict):
            continue
        stmts = doc.get("Statement") or []
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts:
            if not isinstance(st, dict):
                continue
            if str(st.get("Effect") or "").lower() != "allow":
                continue
            princ = st.get("Principal")
            if princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*"):
                wildcard_pols += 1
                findings.append({
                    "resource": pname,
                    "code": "CWLOGS_WILDCARD_RESOURCE_POLICY",
                    "severity": "critical",
                    "detail": f"CloudWatch Logs resource policy {pname} allows wildcard principal '*'.",
                    "remediation": "Restrict resource policy principals to explicit AWS services/accounts.",
                })

    if wildcard_pols > 0:
        sev = "critical"
    elif unencrypted > 0:
        sev = "high"
    elif retention_gaps > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_cwlogs_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "log_groups_audited": len(log_groups),
        "unencrypted_groups": unencrypted,
        "retention_gap_groups": retention_gaps,
        "wildcard_policies": wildcard_pols,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_cwlogs_from_boto3(logs_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    lgs = logs_client.describe_log_groups().get("logGroups", [])
    rps = logs_client.describe_resource_policies().get("resourcePolicies", [])
    return audit_cwlogs_posture(lgs, rps, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS CloudWatch Logs Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Log Groups Audited:** {report['log_groups_audited']}",
        f"- **Unencrypted:** {report['unencrypted_groups']} | **Retention Gaps:** {report['retention_gap_groups']} | **Wildcard Policies:** {report['wildcard_policies']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean CloudWatch Logs perimeter posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-cwlogs-perimeter/audit")
async def api_audit_cwlogs_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lgs = payload.get("log_groups") if isinstance(payload.get("log_groups"), list) else []
    rps = payload.get("resource_policies") if isinstance(payload.get("resource_policies"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_cwlogs_posture(lgs, rps, region=region))


@router.post("/network/aws-cwlogs-perimeter/audit.md")
async def ui_audit_cwlogs_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lgs = payload.get("log_groups") if isinstance(payload.get("log_groups"), list) else []
    rps = payload.get("resource_policies") if isinstance(payload.get("resource_policies"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_cwlogs_posture(lgs, rps, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
