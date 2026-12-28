"""AWS FSx File System KMS Encryption & VPC Subnet Auditor (sandbox Moto).

Audits Amazon FSx file systems via fsx.describe_file_systems for missing
customer-managed KMS encryption keys and VPC subnet placement hygiene.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("file_system_id", "Amazon FSx file system ID", "text"),
    ("file_system_type", "FSx engine type (LUSTRE, WINDOWS, ONTAP, OPENZFS)", "text"),
    ("has_kms_key", "Whether a KMS key ARN/ID is configured on the file system", "bool"),
    ("subnet_count", "Number of VPC subnets attached to the file system", "int"),
    ("risk_level", "Overall FSx file system security risk level", "enum"),
    ("findings", "List of FSx KMS encryption and subnet findings", "list"),
]


def evaluate_fsx_filesystems(filesystems: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in filesystems:
        fs_id = str(item.get("FileSystemId") or item.get("file_system_id") or "")
        fs_type = str(item.get("FileSystemType") or item.get("file_system_type") or "UNKNOWN")
        kms_key = str(item.get("KmsKeyId") or "").strip()
        has_kms = bool(kms_key)
        subnets = item.get("SubnetIds") if isinstance(item.get("SubnetIds"), list) else []

        findings: list[str] = []
        if not has_kms:
            findings.append(f"FSx file system '{fs_id}' ({fs_type}) has no explicit KmsKeyId configured")
        if not subnets:
            findings.append(f"FSx file system '{fs_id}' reports no attached VPC SubnetIds")

        if not has_kms:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "file_system_id": fs_id,
            "file_system_type": fs_type,
            "has_kms_key": has_kms,
            "subnet_count": len(subnets),
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_fsx_kms_enc_sim",
        "mode": "sandbox",
        "filesystem_count": len(rows),
        "missing_kms_count": sum(1 for r in rows if not r["has_kms_key"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_fsx_filesystems(fsx_client: Any) -> dict[str, Any]:
    filesystems = fsx_client.describe_file_systems().get("FileSystems", [])
    return evaluate_fsx_filesystems(filesystems)


@router.post("/api/v1/network/aws-fsx-kms-enc/audit")
async def api_aws_fsx_kms_enc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    filesystems = payload.get("filesystems") if isinstance(payload, dict) and isinstance(payload.get("filesystems"), list) else []
    return JSONResponse(evaluate_fsx_filesystems(filesystems))


@router.get("/network/aws-fsx-kms-enc/report.md")
async def ui_aws_fsx_kms_enc_markdown() -> PlainTextResponse:
    sample = evaluate_fsx_filesystems([
        {"FileSystemId": "fs-01234567", "FileSystemType": "LUSTRE", "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/demo", "SubnetIds": ["subnet-12345678"]}
    ])
    lines = ["# AWS FSx KMS Encryption Audit (sandbox)", "", "| File System | Type | KMS Key | Subnets | Risk |", "| --- | --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['file_system_id']} | {r['file_system_type']} | {r['has_kms_key']} | {r['subnet_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
