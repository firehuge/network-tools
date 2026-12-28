"""FWV244D: AWS CodeBuild Privileged Mode, KMS & Logging Perimeter Auditor (sandbox-verified).

Audits AWS CodeBuild projects for ``privilegedMode == True``, default AWS S3
encryption key instead of a customer-managed KMS key, and missing CloudWatch/S3
build logging.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("projects_audited", "Total CodeBuild projects inspected", "int"),
    ("privileged_projects", "Projects running with privilegedMode=True", "int"),
    ("default_kms_projects", "Projects using default alias/aws/s3 encryption key", "int"),
    ("unlogged_projects", "Projects without CloudWatch/S3 build logs enabled", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_codebuild_posture(
    projects: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    priv = 0
    def_kms = 0
    unlogged = 0

    for proj in projects:
        name = str(proj.get("name") or "unnamed-project")
        env = proj.get("environment") if isinstance(proj.get("environment"), dict) else {}
        if bool(env.get("privilegedMode")):
            priv += 1
            findings.append({
                "resource": name,
                "code": "CODEBUILD_PRIVILEGED_MODE",
                "severity": "high",
                "detail": f"CodeBuild project {name} runs with privilegedMode=True.",
                "remediation": "Disable privilegedMode unless isolated Docker-in-Docker builds strictly require it.",
            })
        ek = str(proj.get("encryptionKey") or "").strip()
        if not ek or ek.endswith(":alias/aws/s3") or ek == "alias/aws/s3":
            def_kms += 1
            findings.append({
                "resource": name,
                "code": "CODEBUILD_DEFAULT_KMS_KEY",
                "severity": "medium",
                "detail": f"CodeBuild project {name} uses default S3 encryption key instead of a CMK.",
                "remediation": "Configure a dedicated customer-managed KMS key for CodeBuild artifacts.",
            })
        lcfg = proj.get("logsConfig") if isinstance(proj.get("logsConfig"), dict) else {}
        cw_en = str((lcfg.get("cloudWatchLogs") or {}).get("status") or "").upper() == "ENABLED"
        s3_en = str((lcfg.get("s3Logs") or {}).get("status") or "").upper() == "ENABLED"
        if not (cw_en or s3_en):
            unlogged += 1
            findings.append({
                "resource": name,
                "code": "CODEBUILD_LOGGING_DISABLED",
                "severity": "medium",
                "detail": f"CodeBuild project {name} has neither CloudWatch nor S3 build logging enabled.",
                "remediation": "Enable CloudWatch Logs or S3 Logs on every CodeBuild project.",
            })

    if priv > 0:
        sev = "high"
    elif def_kms > 0 or unlogged > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_codebuild_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "projects_audited": len(projects),
        "privileged_projects": priv,
        "default_kms_projects": def_kms,
        "unlogged_projects": unlogged,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_codebuild_from_boto3(cb_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    names = cb_client.list_projects().get("projects", [])
    projs = cb_client.batch_get_projects(names=names).get("projects", []) if names else []
    return audit_codebuild_posture(projs, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS CodeBuild Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Projects Audited:** {report['projects_audited']}",
        f"- **Privileged:** {report['privileged_projects']} | **Default KMS:** {report['default_kms_projects']} | **Unlogged:** {report['unlogged_projects']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean CodeBuild perimeter posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-codebuild-perimeter/audit")
async def api_audit_codebuild_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    projs = payload.get("projects") if isinstance(payload.get("projects"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_codebuild_posture(projs, region=region))


@router.post("/network/aws-codebuild-perimeter/audit.md")
async def ui_audit_codebuild_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    projs = payload.get("projects") if isinstance(payload.get("projects"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_codebuild_posture(projs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
