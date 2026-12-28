"""AWS S3 Lifecycle Abort-Incomplete-Multipart & Retention Auditor (sandbox Moto).

Audits S3 buckets via s3.get_bucket_lifecycle_configuration for missing lifecycle rules,
missing AbortIncompleteMultipartUpload cleanup, excessive abort windows (>30 days),
and disabled lifecycle rules.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("bucket_name", "S3 bucket name", "text"),
    ("rule_count", "Total lifecycle rules configured", "int"),
    ("enabled_rule_count", "Enabled lifecycle rules", "int"),
    ("has_abort_mpu", "Whether an enabled AbortIncompleteMultipartUpload rule exists", "bool"),
    ("max_abort_mpu_days", "Configured DaysAfterInitiation for aborting multipart uploads (-1 if none)", "int"),
    ("risk_level", "Overall S3 lifecycle governance risk level", "enum"),
    ("findings", "List of S3 lifecycle governance findings", "list"),
]


def evaluate_s3_lifecycle(buckets: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in buckets:
        name = str(item.get("bucket_name") or "")
        rules = list(item.get("rules") or [])
        findings: list[str] = []

        enabled_rules = [r for r in rules if str(r.get("Status") or "").lower() == "enabled"]
        disabled_ct = len(rules) - len(enabled_rules)
        abort_days: list[int] = []
        for r in enabled_rules:
            mpu = r.get("AbortIncompleteMultipartUpload")
            if isinstance(mpu, dict) and mpu.get("DaysAfterInitiation") is not None:
                try:
                    abort_days.append(int(mpu["DaysAfterInitiation"]))
                except (TypeError, ValueError):
                    pass

        has_abort = len(abort_days) > 0
        max_days = max(abort_days) if abort_days else -1

        if not rules:
            findings.append("No S3 lifecycle configuration present (orphaned multipart uploads and stale objects accumulate)")
        elif not has_abort:
            findings.append("Lifecycle configuration lacks an enabled AbortIncompleteMultipartUpload rule")
        elif max_days > 30:
            findings.append(f"AbortIncompleteMultipartUpload window is {max_days} days (>30 day recommended ceiling)")
        if disabled_ct > 0:
            findings.append(f"{disabled_ct} disabled S3 lifecycle rule(s) detected")

        if not rules:
            risk = "high"
        elif not has_abort or max_days > 30:
            risk = "medium"
        elif disabled_ct > 0:
            risk = "low"
        else:
            risk = "pass"

        rows.append(
            {
                "bucket_name": name,
                "rule_count": len(rules),
                "enabled_rule_count": len(enabled_rules),
                "has_abort_mpu": has_abort,
                "max_abort_mpu_days": max_days,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_s3_lifecycle_abort_sim",
        "mode": "sandbox",
        "bucket_count": len(rows),
        "missing_abort_mpu_count": sum(1 for r in rows if not r["has_abort_mpu"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_s3_lifecycle(s3_client: Any, bucket_names: list[str] | None = None) -> dict[str, Any]:
    names = list(bucket_names) if bucket_names is not None else [
        str(b.get("Name") or "") for b in (s3_client.list_buckets().get("Buckets") or [])
    ]
    records: list[dict[str, Any]] = []
    for name in names:
        try:
            rules = list(s3_client.get_bucket_lifecycle_configuration(Bucket=name).get("Rules") or [])
        except Exception:
            rules = []
        records.append({"bucket_name": name, "rules": rules})
    return evaluate_s3_lifecycle(records)


@router.post("/api/v1/network/aws-s3-lifecycle-abort/audit")
async def api_aws_s3_lifecycle_abort_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    buckets = payload.get("buckets")
    if isinstance(buckets, list):
        return JSONResponse(evaluate_s3_lifecycle(buckets))
    return JSONResponse(evaluate_s3_lifecycle([]))


@router.get("/network/aws-s3-lifecycle-abort/export.md")
async def ui_aws_s3_lifecycle_abort_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS S3 Lifecycle Abort-Multipart Auditor (sandbox)\n\n"
        "Audits S3 buckets for missing lifecycle policies and AbortIncompleteMultipartUpload hygiene.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
