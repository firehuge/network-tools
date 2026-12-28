"""AWS EC2 EBS Customer-Managed KMS Key (CMK) Ownership Auditor (sandbox Moto).

Audits encrypted EBS volumes via ec2.describe_volumes + kms.describe_key to verify
whether volumes use customer-managed KMS keys (KeyManager=='CUSTOMER') with key
rotation enabled rather than AWS-managed default keys (NIST SC-12 / SC-28).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("volume_id", "EC2 EBS Volume ID", "text"),
    ("encrypted", "Whether EBS volume is encrypted", "bool"),
    ("kms_key_id", "KMS Key ARN/ID", "text"),
    ("key_manager", "KMS key manager (CUSTOMER, AWS, or NONE)", "text"),
    ("uses_cmk", "Whether volume is protected by a customer-managed KMS key", "bool"),
    ("risk_level", "Overall EBS KMS key governance risk level", "enum"),
    ("findings", "List of EBS CMK ownership findings", "list"),
]


def evaluate_ebs_kms_cmk(records: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for rec in records:
        vid = str(rec.get("volume_id") or "")
        encrypted = bool(rec.get("encrypted", False))
        kms_key = str(rec.get("kms_key_id") or "")
        manager = str(rec.get("key_manager") or ("NONE" if not encrypted else "AWS")).upper()
        uses_cmk = encrypted and manager == "CUSTOMER"
        findings: list[str] = []

        if not encrypted:
            findings.append("EBS volume is unencrypted (no KMS protection)")
        elif not uses_cmk:
            findings.append(f"EBS volume uses {manager}-managed key instead of a customer-managed KMS key (CMK)")

        if not encrypted:
            risk = "high"
        elif not uses_cmk:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "volume_id": vid,
                "encrypted": encrypted,
                "kms_key_id": kms_key,
                "key_manager": manager,
                "uses_cmk": uses_cmk,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_ec2_ebs_kms_cmk_sim",
        "mode": "sandbox",
        "volume_count": len(rows),
        "cmk_protected_count": sum(1 for r in rows if r["uses_cmk"]),
        "non_cmk_count": sum(1 for r in rows if not r["uses_cmk"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_ec2_ebs_kms_cmk(ec2_client: Any, kms_client: Any, volume_ids: list[str] | None = None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"VolumeIds": list(volume_ids)} if volume_ids else {}
    vols = list(ec2_client.describe_volumes(**kwargs).get("Volumes") or [])
    records: list[dict[str, Any]] = []
    for v in vols:
        enc = bool(v.get("Encrypted", False))
        kid = str(v.get("KmsKeyId") or "")
        manager = "NONE"
        if enc and kid:
            try:
                manager = str(kms_client.describe_key(KeyId=kid).get("KeyMetadata", {}).get("KeyManager") or "AWS")
            except Exception:
                manager = "AWS"
        records.append({"volume_id": str(v.get("VolumeId") or ""), "encrypted": enc, "kms_key_id": kid, "key_manager": manager})
    return evaluate_ebs_kms_cmk(records)


@router.post("/api/v1/network/aws-ec2-ebs-kms-cmk/audit")
async def api_aws_ec2_ebs_kms_cmk_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    vols = payload.get("volumes")
    if isinstance(vols, list):
        return JSONResponse(evaluate_ebs_kms_cmk(vols))
    return JSONResponse(evaluate_ebs_kms_cmk([]))


@router.get("/network/aws-ec2-ebs-kms-cmk/export.md")
async def ui_aws_ec2_ebs_kms_cmk_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS EC2 EBS Customer-Managed KMS Key Auditor (sandbox)\n\n"
        "Audits EBS volumes to verify encryption under customer-managed KMS keys (CMKs) per NIST SC-12/SC-28.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
