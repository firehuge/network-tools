"""AWS EC2 EBS Volume Encryption-at-Rest & Orphan Hygiene Auditor (sandbox Moto).

Checks EBS volumes via ec2.describe_volumes for unencrypted volumes (CIS AWS 2.2.1 /
NIST SC-28), legacy gp2 volume types, and unattached/orphaned volumes in available state.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("volume_id", "EC2 EBS Volume ID", "text"),
    ("availability_zone", "Volume availability zone", "text"),
    ("size_gib", "Volume size in GiB", "int"),
    ("volume_type", "EBS volume type (gp3, gp2, io2, etc.)", "text"),
    ("state", "EBS volume attachment state", "text"),
    ("encrypted", "Whether EBS volume is encrypted at rest", "bool"),
    ("kms_key_id", "KMS key ARN/ID protecting the volume", "text"),
    ("attached_instances", "Number of active EC2 instance attachments", "int"),
    ("risk_level", "Overall EBS volume risk level", "enum"),
    ("findings", "List of EBS encryption and hygiene findings", "list"),
]


def evaluate_ebs_volumes(volumes: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate EC2 describe_volumes payload for encryption and orphan hygiene."""
    rows: list[dict[str, Any]] = []
    for vol in volumes:
        vid = str(vol.get("VolumeId") or "")
        az = str(vol.get("AvailabilityZone") or "")
        size = int(vol.get("Size") or 0)
        vtype = str(vol.get("VolumeType") or "")
        state = str(vol.get("State") or "")
        encrypted = bool(vol.get("Encrypted", False))
        kms_key = str(vol.get("KmsKeyId") or "")
        attachments = vol.get("Attachments") or []
        findings: list[str] = []

        if not encrypted:
            findings.append("EBS volume is not encrypted at rest (CIS AWS 2.2.1 / NIST SC-28)")
        if state == "available" or len(attachments) == 0:
            findings.append("EBS volume is unattached/orphaned (cost waste and stale data risk)")
        if vtype == "gp2":
            findings.append("Legacy gp2 volume type detected; migrate to gp3 for cost and IOPS efficiency")
        for att in attachments:
            if not bool(att.get("DeleteOnTermination", True)):
                findings.append("Attachment has DeleteOnTermination=False; risk of orphaned sensitive data")

        if not encrypted:
            risk = "high"
        elif state == "available" or len(attachments) == 0:
            risk = "medium"
        elif findings:
            risk = "low"
        else:
            risk = "pass"

        rows.append(
            {
                "volume_id": vid,
                "availability_zone": az,
                "size_gib": size,
                "volume_type": vtype,
                "state": state,
                "encrypted": encrypted,
                "kms_key_id": kms_key,
                "attached_instances": len(attachments),
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_ec2_ebs_volume_sim",
        "mode": "sandbox",
        "volume_count": len(rows),
        "unencrypted_count": sum(1 for r in rows if not r["encrypted"]),
        "orphaned_count": sum(1 for r in rows if r["attached_instances"] == 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_ec2_ebs_volumes(ec2_client: Any, volume_ids: list[str] | None = None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if volume_ids:
        kwargs["VolumeIds"] = list(volume_ids)
    resp = ec2_client.describe_volumes(**kwargs)
    return evaluate_ebs_volumes(list(resp.get("Volumes") or []))


@router.post("/api/v1/network/aws-ec2-ebs-volume/audit")
async def api_aws_ec2_ebs_volume_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    volumes = payload.get("volumes")
    if isinstance(volumes, list):
        return JSONResponse(evaluate_ebs_volumes(volumes))
    return JSONResponse(evaluate_ebs_volumes([]))


@router.get("/network/aws-ec2-ebs-volume/export.md")
async def ui_aws_ec2_ebs_volume_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS EC2 EBS Volume Encryption & Orphan Auditor (sandbox)\n\n"
        "Audits EBS volumes for encryption-at-rest (CIS 2.2.1 / NIST SC-28), legacy gp2 drift, and unattached volumes.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
