"""FWV243D: AWS Backup Vault Encryption & Immutability Lock Auditor (sandbox-verified).

Audits AWS Backup vaults for customer-managed KMS encryption
(``EncryptionKeyArn``) and Vault Lock immutability (``Locked == True``) to
protect firewall/server recovery points from ransomware deletion.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("vaults_audited", "Total AWS Backup vaults inspected", "int"),
    ("unencrypted_vaults", "Backup vaults without KMS CMK EncryptionKeyArn", "int"),
    ("unlocked_vaults", "Backup vaults without Vault Lock immutability", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_backup_vaults_posture(
    vaults: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unenc = 0
    unlocked = 0

    for v in vaults:
        vname = str(v.get("BackupVaultName") or "unnamed-vault")
        if not str(v.get("EncryptionKeyArn") or "").strip():
            unenc += 1
            findings.append({
                "resource": vname,
                "code": "BACKUP_VAULT_NO_KMS_CMK",
                "severity": "high",
                "detail": f"AWS Backup vault {vname} has no customer-managed KMS EncryptionKeyArn.",
                "remediation": "Configure a dedicated KMS CMK for the AWS Backup vault.",
            })
        if not bool(v.get("Locked")):
            unlocked += 1
            findings.append({
                "resource": vname,
                "code": "BACKUP_VAULT_UNLOCKED",
                "severity": "high",
                "detail": f"AWS Backup vault {vname} does not have Vault Lock immutability enabled.",
                "remediation": "Enable AWS Backup Vault Lock (Compliance Mode) to prevent ransomware deletion.",
            })

    sev = "high" if (unenc > 0 or unlocked > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_backup_vault_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "vaults_audited": len(vaults),
        "unencrypted_vaults": unenc,
        "unlocked_vaults": unlocked,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_backup_vaults_from_boto3(backup_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    vs = backup_client.list_backup_vaults().get("BackupVaultList", [])
    return audit_backup_vaults_posture(vs, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Backup Vault Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Vaults Audited:** {report['vaults_audited']}",
        f"- **Unencrypted:** {report['unencrypted_vaults']} | **Unlocked:** {report['unlocked_vaults']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean AWS Backup vault posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-backup-vault-perimeter/audit")
async def api_audit_backup_vault_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vs = payload.get("vaults") if isinstance(payload.get("vaults"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_backup_vaults_posture(vs, region=region))


@router.post("/network/aws-backup-vault-perimeter/audit.md")
async def ui_audit_backup_vault_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vs = payload.get("vaults") if isinstance(payload.get("vaults"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_backup_vaults_posture(vs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
