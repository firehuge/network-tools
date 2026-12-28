"""AWS Kinesis Video Streams KMS Encryption Auditor (sandbox Moto).

Audits Kinesis Video Streams via kinesisvideo.list_streams for streams encrypted
with the default service key instead of a customer managed KMS key.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("stream_name", "Kinesis Video stream name", "text"),
    ("kms_key_id", "KMS key protecting the stream, if explicitly set", "text"),
    ("customer_managed_kms", "Whether a customer managed KMS key is used", "bool"),
    ("retention_hours", "Stream data retention in hours", "int"),
    ("risk_level", "Overall Kinesis Video encryption risk level", "enum"),
    ("findings", "List of Kinesis Video KMS encryption findings", "list"),
]


def _is_customer_managed(kms_key_id: str) -> bool:
    key = (kms_key_id or "").strip().lower()
    if not key:
        return False
    return "aws/kinesisvideo" not in key and not key.endswith("/default_key")


def evaluate_kinesisvideo_streams(streams: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in streams:
        if not isinstance(item, dict):
            continue
        name = str(item.get("StreamName") or item.get("stream_name") or "")
        kms = str(item.get("KmsKeyId") or "")
        cmk = _is_customer_managed(kms)
        try:
            retention = int(item.get("DataRetentionInHours", 0) or 0)
        except (TypeError, ValueError):
            retention = 0

        findings: list[str] = []
        if not cmk:
            findings.append(f"Kinesis Video stream '{name}' is not encrypted with a customer managed KMS key")

        rows.append({
            "stream_name": name,
            "kms_key_id": kms,
            "customer_managed_kms": cmk,
            "retention_hours": retention,
            "risk_level": "pass" if cmk else "medium",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_kinesisvideo_kms_sim",
        "mode": "sandbox",
        "stream_count": len(rows),
        "default_key_count": sum(1 for r in rows if not r["customer_managed_kms"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_kinesisvideo_streams(kv_client: Any) -> dict[str, Any]:
    streams: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = kv_client.list_streams(**kwargs)
        streams.extend(page.get("StreamInfoList", []))
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_kinesisvideo_streams(streams)


@router.post("/api/v1/network/aws-kinesisvideo-kms/audit")
async def api_aws_kinesisvideo_kms_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    streams = payload.get("streams") if isinstance(payload, dict) and isinstance(payload.get("streams"), list) else []
    return JSONResponse(evaluate_kinesisvideo_streams(streams))


@router.get("/network/aws-kinesisvideo-kms/report.md")
async def ui_aws_kinesisvideo_kms_markdown() -> PlainTextResponse:
    sample = evaluate_kinesisvideo_streams([
        {"StreamName": "cam-secure", "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/cmk-kv", "DataRetentionInHours": 24}
    ])
    lines = ["# AWS Kinesis Video KMS Audit (sandbox)", "", "| Stream | Customer Managed KMS | Retention Hours | Risk |", "| --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['stream_name']} | {r['customer_managed_kms']} | {r['retention_hours']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
