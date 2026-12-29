"""AWS Backup Vault Lock Auditor (sandbox Moto).

Audits AWS Backup vaults via backup.list_backup_vaults for vaults that are not
locked, so recovery points can be deleted before their retention expires.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("vault_name", "AWS Backup vault name", "text"),
    ("locked", "Whether the backup vault lock is enabled", "bool"),
    ("min_retention_days", "Minimum retention days enforced by the vault lock", "int"),
    ("risk_level", "Overall AWS Backup vault lock risk level", "enum"),
    ("findings", "List of AWS Backup vault lock findings", "list"),
]


def evaluate_backup_vaults(vaults: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for v in vaults:
        if not isinstance(v, dict):
            continue
        name = str(v.get("BackupVaultName") or v.get("vault_name") or "")
        locked = bool(v.get("Locked"))
        try:
            days = int(v.get("MinRetentionDays") or 0)
        except (TypeError, ValueError):
            days = 0
        findings: list[str] = []
        if not locked:
            findings.append(f"AWS Backup vault '{name}' is not locked")
        rows.append({
            "vault_name": name,
            "locked": locked,
            "min_retention_days": days,
            "risk_level": "pass" if locked else "high",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_backup_vault_lock_sim",
        "mode": "sandbox",
        "vault_count": len(rows),
        "unlocked_count": sum(1 for r in rows if not r["locked"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_backup_vault_lock(backup_client: Any) -> dict[str, Any]:
    vaults = backup_client.list_backup_vaults().get("BackupVaultList", [])
    return evaluate_backup_vaults(vaults if isinstance(vaults, list) else [])


@router.post("/api/v1/network/aws-backup-vault-lock/audit")
async def api_aws_backup_vault_lock_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vaults = payload.get("vaults") if isinstance(payload, dict) and isinstance(payload.get("vaults"), list) else []
    return JSONResponse(evaluate_backup_vaults(vaults))


@router.get("/network/aws-backup-vault-lock/report.md")
async def ui_aws_backup_vault_lock_markdown() -> PlainTextResponse:
    sample = evaluate_backup_vaults([{"BackupVaultName": "vault-locked", "Locked": True, "MinRetentionDays": 7}])
    lines = ["# AWS Backup Vault Lock Audit (sandbox)", "", "| Vault | Locked | Min Retention Days | Risk |", "| --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['vault_name']} | {r['locked']} | {r['min_retention_days']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
