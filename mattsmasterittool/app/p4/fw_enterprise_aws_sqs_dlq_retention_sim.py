"""AWS SQS Dead-Letter Queue (RedrivePolicy) & Retention Resilience Auditor (sandbox Moto).

Audits SQS queues via sqs.list_queues and sqs.get_queue_attributes for missing
Dead-Letter Queue (RedrivePolicy) poison-pill isolation, low message retention,
and unbounded maxReceiveCount.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("queue_name", "SQS queue name", "text"),
    ("has_dlq", "Whether RedrivePolicy dead-letter queue is configured", "bool"),
    ("max_receive_count", "Configured RedrivePolicy maxReceiveCount (-1 if unset)", "int"),
    ("retention_seconds", "MessageRetentionPeriod in seconds", "int"),
    ("visibility_timeout_seconds", "VisibilityTimeout in seconds", "int"),
    ("risk_level", "Overall SQS queue resilience risk level", "enum"),
    ("findings", "List of SQS DLQ and retention findings", "list"),
]


def evaluate_sqs_dlq_retention(queues: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in queues:
        qname = str(item.get("queue_name") or "")
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        is_dlq_self = qname.lower().endswith("-dlq") or qname.lower().endswith("_dlq")
        redrive_raw = attrs.get("RedrivePolicy")
        has_dlq = False
        max_rc = -1
        if redrive_raw:
            try:
                rp = json.loads(redrive_raw) if isinstance(redrive_raw, str) else redrive_raw
                if isinstance(rp, dict) and rp.get("deadLetterTargetArn"):
                    has_dlq = True
                    max_rc = int(rp.get("maxReceiveCount") or -1)
            except Exception:
                pass
        try:
            ret_sec = int(attrs.get("MessageRetentionPeriod") or 345600)
        except (TypeError, ValueError):
            ret_sec = 345600
        try:
            vis_sec = int(attrs.get("VisibilityTimeout") or 30)
        except (TypeError, ValueError):
            vis_sec = 30

        findings: list[str] = []
        if not is_dlq_self and not has_dlq:
            findings.append(f"SQS queue '{qname}' has no RedrivePolicy dead-letter queue (poison-pill loop risk)")
        if has_dlq and max_rc > 10:
            findings.append(f"RedrivePolicy maxReceiveCount={max_rc} (>10 retries slows poison-pill isolation)")
        if ret_sec < 86400:
            findings.append(f"Short MessageRetentionPeriod ({ret_sec}s < 24h) risks message loss during outages")

        if not is_dlq_self and not has_dlq:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "queue_name": qname,
                "has_dlq": has_dlq,
                "max_receive_count": max_rc,
                "retention_seconds": ret_sec,
                "visibility_timeout_seconds": vis_sec,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_sqs_dlq_retention_sim",
        "mode": "sandbox",
        "queue_count": len(rows),
        "missing_dlq_count": sum(1 for r in rows if not r["has_dlq"] and not r["queue_name"].lower().endswith(("-dlq", "_dlq"))),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_sqs_dlq_retention(sqs_client: Any) -> dict[str, Any]:
    urls = list(sqs_client.list_queues().get("QueueUrls") or [])
    records: list[dict[str, Any]] = []
    for u in urls:
        attrs = dict(sqs_client.get_queue_attributes(QueueUrl=u, AttributeNames=["All"]).get("Attributes") or {})
        records.append({"queue_name": str(u).rstrip("/").split("/")[-1], "attributes": attrs})
    return evaluate_sqs_dlq_retention(records)


@router.post("/api/v1/network/aws-sqs-dlq-retention/audit")
async def api_aws_sqs_dlq_retention_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    queues = payload.get("queues")
    if isinstance(queues, list):
        return JSONResponse(evaluate_sqs_dlq_retention(queues))
    return JSONResponse(evaluate_sqs_dlq_retention([]))


@router.get("/network/aws-sqs-dlq-retention/export.md")
async def ui_aws_sqs_dlq_retention_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS SQS Dead-Letter Queue & Retention Auditor (sandbox)\n\n"
        "Audits SQS queues for RedrivePolicy DLQ isolation and message retention resilience.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
