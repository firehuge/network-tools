"""AWS CloudTrail Multi-Region Network API Audit, Log Validation & KMS Auditor (sandbox Moto sim, FWV239C)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("trail_count", "Total CloudTrail trails audited", "int"),
    ("single_region_count", "Trails without IsMultiRegionTrail=True", "int"),
    ("log_validation_disabled_count", "Trails without LogFileValidationEnabled=True", "int"),
    ("unencrypted_count", "Trails without KmsKeyId encryption", "int"),
    ("inactive_logging_count", "Trails with IsLogging=False", "int"),
    ("finding_count", "Total CloudTrail audit posture findings", "int"),
    ("posture_score", "CloudTrail audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_cloudtrail_network_audit_kms(
    cloudtrail_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    trails: list[dict[str, Any]] = []
    statuses: dict[str, bool] = {}

    if snapshot is not None:
        trails = list(snapshot.get("Trails") or [])
        statuses = {str(k): bool(v) for k, v in (snapshot.get("LoggingStatus") or {}).items()}
    elif cloudtrail_client is not None:
        trails = list((cloudtrail_client.describe_trails() or {}).get("trailList") or [])
        for tr in trails:
            tname = str(tr.get("Name", ""))
            try:
                st = cloudtrail_client.get_trail_status(Name=tname) or {}
                statuses[tname] = bool(st.get("IsLogging", False))
            except Exception:
                statuses[tname] = False

    single_reg = 0
    no_val = 0
    unenc = 0
    inactive = 0

    for tr in trails:
        tname = str(tr.get("Name", "unknown"))
        if not bool(tr.get("IsMultiRegionTrail", False)):
            single_reg += 1
            findings.append({
                "severity": "high",
                "control": "CIS-AWS-CLOUDTRAIL-MULTI-REGION",
                "detail": f"CloudTrail {tname} is not a multi-region trail.",
                "remediation": "Set IsMultiRegionTrail=True so firewall/VPC API changes in all regions are logged.",
            })
        if not bool(tr.get("LogFileValidationEnabled", False)):
            no_val += 1
            findings.append({
                "severity": "high",
                "control": "NIST-AU-9-CLOUDTRAIL-LOG-VALIDATION",
                "detail": f"CloudTrail {tname} has LogFileValidationEnabled=False.",
                "remediation": "Enable SHA-256 digest log-file integrity validation.",
            })
        if not str(tr.get("KmsKeyId", "")).strip():
            unenc += 1
            findings.append({
                "severity": "medium",
                "control": "NIST-SC-28-CLOUDTRAIL-KMS",
                "detail": f"CloudTrail {tname} does not encrypt log files with a KMS CMK.",
                "remediation": "Configure KmsKeyId on the CloudTrail trail.",
            })
        if not statuses.get(tname, False):
            inactive += 1
            findings.append({
                "severity": "critical",
                "control": "NIST-AU-2-CLOUDTRAIL-NOT-LOGGING",
                "detail": f"CloudTrail {tname} has IsLogging=False (not actively capturing API events).",
                "remediation": "Call start_logging on the trail immediately.",
            })

    deduction = sum(
        30 if f["severity"] == "critical" else 20 if f["severity"] == "high" else 10
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "trail_count": len(trails),
        "single_region_count": single_reg,
        "log_validation_disabled_count": no_val,
        "unencrypted_count": unenc,
        "inactive_logging_count": inactive,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-cloudtrail-network-audit-kms-sandbox/audit")
async def api_audit_aws_cloudtrail_network_audit_kms(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    region = str(payload.get("region") or "us-east-1")
    snapshot = payload.get("snapshot") if isinstance(payload.get("snapshot"), dict) else {}
    return audit_aws_cloudtrail_network_audit_kms(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
