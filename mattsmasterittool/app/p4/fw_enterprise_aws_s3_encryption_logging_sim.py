"""Moto sandbox AWS S3 bucket default SSE-KMS encryption and server access logging auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("bucket", "S3 bucket name", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("sse_algorithm", "Default server-side encryption algorithm", "text"),
    ("kms_key_id", "Configured KMS key ID or alias", "text"),
    ("bucket_key_enabled", "S3 Bucket Key enabled", "bool"),
    ("logging_enabled", "Server access logging enabled", "bool"),
    ("log_target_bucket", "Target bucket for server access logs", "text"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_s3_encryption_logging(
    region: str = "us-east-1",
    bucket_names: list[str] | None = None,
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("s3", region_name=region)
    if bucket_names is not None:
        names = list(bucket_names)
    else:
        names = [str(b.get("Name", "")) for b in (client.list_buckets().get("Buckets") or []) if b.get("Name")]
    rows: list[dict[str, Any]] = []
    for name in names:
        sse_alg = "NONE"
        kms_id = ""
        bucket_key = False
        try:
            enc = client.get_bucket_encryption(Bucket=name)
            rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules") or []
            if rules:
                default = rules[0].get("ApplyServerSideEncryptionByDefault") or {}
                sse_alg = str(default.get("SSEAlgorithm", "NONE"))
                kms_id = str(default.get("KMSMasterKeyID", "") or "")
                bucket_key = bool(rules[0].get("BucketKeyEnabled", False))
        except Exception:
            sse_alg = "NONE"

        logging_enabled = False
        log_target = ""
        try:
            lg = client.get_bucket_logging(Bucket=name)
            le = lg.get("LoggingEnabled")
            if isinstance(le, dict) and le.get("TargetBucket"):
                logging_enabled = True
                log_target = str(le.get("TargetBucket", ""))
        except Exception:
            logging_enabled = False

        findings: list[str] = []
        if sse_alg == "NONE":
            findings.append("No default server-side encryption configured on bucket")
        elif sse_alg != "aws:kms":
            findings.append(f"Bucket uses {sse_alg} instead of customer-managed aws:kms encryption")
        if sse_alg == "aws:kms" and not bucket_key:
            findings.append("S3 Bucket Key disabled on KMS-encrypted bucket (higher KMS API cost)")
        if not logging_enabled:
            findings.append("S3 server access logging is disabled; forensic audit trail missing")
        if sse_alg == "NONE" or (sse_alg != "aws:kms" and not logging_enabled):
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "bucket": name,
            "verification_tier": "sandbox",
            "sse_algorithm": sse_alg,
            "kms_key_id": kms_id,
            "bucket_key_enabled": bucket_key,
            "logging_enabled": logging_enabled,
            "log_target_bucket": log_target,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_s3_encryption_logging_sim",
        "verification_tier": "sandbox",
        "total_buckets": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-s3-encryption-logging-sim/audit")
async def api_audit_aws_s3_encryption_logging(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    buckets = payload.get("bucket_names") if isinstance(payload, dict) else None
    return audit_aws_s3_encryption_logging(region=region, bucket_names=buckets)


def register(app, T=None):
    app.include_router(router)
