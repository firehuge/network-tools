"""Moto sandbox AWS ECS cluster Container Insights telemetry and runtime visibility auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("cluster_name", "ECS cluster name", "text"),
    ("status", "ECS cluster status", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("container_insights", "Container Insights setting (enabled/enhanced/disabled)", "text"),
    ("running_tasks_count", "Running ECS tasks", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_ecs_cluster_insights(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("ecs", region_name=region)
    arns = client.list_clusters().get("clusterArns") or []
    clusters = client.describe_clusters(clusters=arns, include=["SETTINGS"]).get("clusters") or [] if arns else []
    rows: list[dict[str, Any]] = []
    for cl in clusters:
        cname = str(cl.get("clusterName", ""))
        status = str(cl.get("status", "UNKNOWN"))
        running = int(cl.get("runningTasksCount", 0) or 0)
        insights = "disabled"
        for s in cl.get("settings") or []:
            if str(s.get("name", "")) == "containerInsights":
                insights = str(s.get("value", "disabled")).lower()
        findings: list[str] = []
        if insights not in ("enabled", "enhanced"):
            findings.append("ECS Container Insights is disabled; container network/CPU anomaly telemetry missing")
        risk = "medium" if findings else "low"
        rows.append({
            "cluster_name": cname,
            "status": status,
            "verification_tier": "sandbox",
            "container_insights": insights,
            "running_tasks_count": running,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_ecs_cluster_insights_sim",
        "verification_tier": "sandbox",
        "total_clusters": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-ecs-cluster-insights-sim/audit")
async def api_audit_aws_ecs_cluster_insights(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_ecs_cluster_insights(region=region)


def register(app, T=None):
    app.include_router(router)
