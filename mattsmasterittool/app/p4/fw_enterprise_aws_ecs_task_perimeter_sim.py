"""FWV243B: AWS ECS Cluster & Task Definition Perimeter Auditor (sandbox-verified).

Audits AWS ECS task definitions for ``networkMode == "host"``, privileged
containers (``privileged == True``), and plaintext secret environment variables,
plus cluster Container Insights telemetry.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_SECRET_ENV_TOKENS = ("PASSWORD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY")

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("task_defs_audited", "Total ECS task definitions inspected", "int"),
    ("host_network_tasks", "Task definitions using host networkMode", "int"),
    ("privileged_containers", "Containers running with privileged=True", "int"),
    ("plaintext_secret_envs", "Containers exposing plaintext secret env vars", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_ecs_task_posture(
    task_definitions: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    host_net = 0
    priv_cnt = 0
    secret_env = 0

    for td in task_definitions:
        fam = str(td.get("family") or "unnamed-task")
        if str(td.get("networkMode") or "").lower() == "host":
            host_net += 1
            findings.append({
                "resource": fam,
                "code": "ECS_HOST_NETWORK_MODE",
                "severity": "high",
                "detail": f"ECS task definition {fam} uses networkMode=host.",
                "remediation": "Use awsvpc networkMode with dedicated task security groups.",
            })
        for cd in (td.get("containerDefinitions") or []):
            if not isinstance(cd, dict):
                continue
            cname = str(cd.get("name") or "container")
            if bool(cd.get("privileged")):
                priv_cnt += 1
                findings.append({
                    "resource": f"{fam}/{cname}",
                    "code": "ECS_PRIVILEGED_CONTAINER",
                    "severity": "critical",
                    "detail": f"Container {fam}/{cname} runs with privileged=True.",
                    "remediation": "Disable privileged mode and grant only minimal Linux capabilities.",
                })
            for env in (cd.get("environment") or []):
                if not isinstance(env, dict):
                    continue
                ename = str(env.get("name") or "").upper()
                if any(tok in ename for tok in _SECRET_ENV_TOKENS):
                    secret_env += 1
                    findings.append({
                        "resource": f"{fam}/{cname}",
                        "code": "ECS_PLAINTEXT_SECRET_ENV",
                        "severity": "high",
                        "detail": f"Container {fam}/{cname} defines plaintext secret env var {ename}.",
                        "remediation": "Inject secrets via ECS secrets (Secrets Manager / SSM SecureString).",
                    })

    if priv_cnt > 0:
        sev = "critical"
    elif host_net > 0 or secret_env > 0:
        sev = "high"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ecs_task_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "task_defs_audited": len(task_definitions),
        "host_network_tasks": host_net,
        "privileged_containers": priv_cnt,
        "plaintext_secret_envs": secret_env,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_ecs_from_boto3(ecs_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for arn in ecs_client.list_task_definitions().get("taskDefinitionArns", []):
        rows.append(ecs_client.describe_task_definition(taskDefinition=arn).get("taskDefinition", {}))
    return audit_ecs_task_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS ECS Task Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Task Definitions Audited:** {report['task_defs_audited']}",
        f"- **Host Network:** {report['host_network_tasks']} | **Privileged:** {report['privileged_containers']} | **Plaintext Secrets:** {report['plaintext_secret_envs']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean ECS task perimeter posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ecs-task-perimeter/audit")
async def api_audit_ecs_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tds = payload.get("task_definitions") if isinstance(payload.get("task_definitions"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_ecs_task_posture(tds, region=region))


@router.post("/network/aws-ecs-task-perimeter/audit.md")
async def ui_audit_ecs_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tds = payload.get("task_definitions") if isinstance(payload.get("task_definitions"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_ecs_task_posture(tds, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
