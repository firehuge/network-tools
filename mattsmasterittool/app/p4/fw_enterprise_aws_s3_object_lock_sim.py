"""Moto sandbox AWS S3 Object Lock WORM immutability (SEC 17a-4 / NIST SP 800-209) auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("bucket", "S3 bucket name", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("object_lock_enabled", "Object Lock enabled on bucket", "bool"),
    ("retention_mode", "Default retention mode (COMPLIANCE/GOVERNANCE/NONE)", "text"),
    ("retention_days", "Default retention period in days", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_s3_object_lock(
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
        lock_enabled = False
        mode = "NONE"
        days = 0
        try:
            cfg = client.get_object_lock_configuration(Bucket=name).get("ObjectLockConfiguration") or {}
            lock_enabled = str(cfg.get("ObjectLockEnabled", "")) == "Enabled"
            ret = (cfg.get("Rule") or {}).get("DefaultRetention") or {}
            if ret:
                mode = str(ret.get("Mode", "NONE"))
                days = int(ret.get("Days", 0) or (int(ret.get("Years", 0) or 0) * 365))
        except Exception:
            lock_enabled = False

        findings: list[str] = []
        if not lock_enabled:
            findings.append("S3 Object Lock WORM protection is not enabled; log archives vulnerable to ransomware deletion")
        elif mode == "NONE":
            findings.append("Object Lock is enabled without a default retention rule")
        elif mode == "GOVERNANCE":
            findings.append("Object Lock uses GOVERNANCE mode (privileged users can bypass); prefer COMPLIANCE for audit logs")
        if lock_enabled and mode != "NONE" and days < 90:
            findings.append(f"Default WORM retention ({days} days) is below 90-day incident-response baseline")

        if not lock_enabled:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "bucket": name,
            "verification_tier": "sandbox",
            "object_lock_enabled": lock_enabled,
            "retention_mode": mode,
            "retention_days": days,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_s3_object_lock_sim",
        "verification_tier": "sandbox",
        "total_buckets": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-s3-object-lock-sim/audit")
async def api_audit_aws_s3_object_lock(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    buckets = payload.get("bucket_names") if isinstance(payload, dict) else None
    return audit_aws_s3_object_lock(region=region, bucket_names=buckets)


def register(app, T=None):
    app.include_router(router)
