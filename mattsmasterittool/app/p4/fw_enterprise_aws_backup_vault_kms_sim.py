"""AWS Backup Vault Customer-Managed Key Auditor (sandbox Moto).

Audits AWS Backup vaults via backup.list_backup_vaults for vaults that do not
record a customer-managed KMS key in EncryptionKeyArn.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("vault_name", "AWS Backup vault name", "text"),
    ("customer_managed_key", "Whether the vault records a customer-managed KMS key", "bool"),
    ("encryption_key_arn", "EncryptionKeyArn recorded on the vault, if any", "text"),
    ("risk_level", "Overall AWS Backup vault encryption risk level", "enum"),
    ("findings", "List of AWS Backup vault encryption findings", "list"),
]


def evaluate_backup_vault_kms(vaults: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for v in vaults:
        if not isinstance(v, dict):
            continue
        name = str(v.get("BackupVaultName") or v.get("vault_name") or "")
        key = str(v.get("EncryptionKeyArn") or v.get("encryption_key_arn") or "").strip()
        cmk = bool(key)
        findings: list[str] = []
        if not cmk:
            findings.append(f"AWS Backup vault '{name}' does not record a customer-managed KMS key")
        rows.append({
            "vault_name": name,
            "customer_managed_key": cmk,
            "encryption_key_arn": key,
            "risk_level": "pass" if cmk else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_backup_vault_kms_sim",
        "mode": "sandbox",
        "vault_count": len(rows),
        "missing_cmk_count": sum(1 for r in rows if not r["customer_managed_key"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_backup_vault_kms(backup_client: Any) -> dict[str, Any]:
    vaults = backup_client.list_backup_vaults().get("BackupVaultList", [])
    return evaluate_backup_vault_kms(vaults if isinstance(vaults, list) else [])


@router.post("/api/v1/network/aws-backup-vault-kms/audit")
async def api_aws_backup_vault_kms_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vaults = payload.get("vaults") if isinstance(payload, dict) and isinstance(payload.get("vaults"), list) else []
    return JSONResponse(evaluate_backup_vault_kms(vaults))


@router.get("/network/aws-backup-vault-kms/report.md")
async def ui_aws_backup_vault_kms_markdown() -> PlainTextResponse:
    sample = evaluate_backup_vault_kms([{"BackupVaultName": "vault-cmk", "EncryptionKeyArn": "arn:aws:kms:us-east-1:123456789012:key/example"}])
    lines = ["# AWS Backup Vault KMS Audit (sandbox)", "", "| Vault | Customer Managed Key | Risk |", "| --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['vault_name']} | {r['customer_managed_key']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
