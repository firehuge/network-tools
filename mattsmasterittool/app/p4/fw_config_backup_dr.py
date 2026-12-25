"""Network Config Backup, Golden-Baseline Drift & Ransomware-Resilient Recovery Auditor (NIST CP-9/CM-2).

Audits firewall and network-device configuration backup, encryption, immutability, and recovery
readiness across Palo Alto Panorama/PAN-OS, FortiManager/FortiGate, Cisco IOS-XE/Catalyst,
Juniper Junos, pfSense, VyOS, and Oxidized/RANCID:
- Automated scheduled backups (archive/kron/auto-backup/Oxidized/RANCID, flagging disabled/manual).
- Encrypted backup transport & at-rest storage (SFTP/SCP/HTTPS/AES-256/GPG; flags plaintext TFTP/FTP).
- Versioned / immutable / offsite retention (Git, S3 Object-Lock, WORM, offsite/air-gapped vault).
- Golden-baseline template & automated config-drift detection.
- Secret/password encryption in exported configs (type-6 AES/master-key/password-encryption; flags plaintext password 0).
- Tested restore / DR rollback drill & RPO/RTO verification.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_CONFIG_BACKUP_DR = (
    ("vendor", "Detected or specified network backup / device platform"),
    ("backup_dr_score", "NIST CP-9/CM-2 network config backup & DR score (0-100)", "int"),
    ("backup_dr_grade", "Config backup & DR readiness letter grade (A-F)"),
    ("ransomware_recovery_ready", "Whether network config backup meets NIST CP-9 & CISA ransomware recovery baseline", "bool"),
    ("checks", "Per-control config backup & DR check outcomes", "list"),
    ("recommendations", "Prioritized config backup & DR hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("panorama", "scheduled-config-export", "pan-os")):
        return "panos"
    if any(k in low for k in ("fortimanager", "auto-backup", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("archive", "write-memory", "ios-xe", "cisco")):
        return "cisco"
    if any(k in low for k in ("archival configuration", "transfer-on-commit", "junos")):
        return "junos"
    if any(k in low for k in ("oxidized", "rancid")):
        return "oxidized_rancid"
    return "generic"


def audit_config_backup_dr(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit network config backup, encryption, immutability & recovery posture against NIST CP-9/CM-2."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty network configuration backup / archival policy text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    auto_backup = bool(
        re.search(
            r"\b(?:archive\b|write-memory|transfer-on-commit|scheduled-config-export|auto-backup|oxidized|rancid|cron|time-period\s+\d+)\b",
            low,
        )
    ) and not bool(re.search(r"\b(?:backup\s+disabled|no\s+archive|auto-backup\s+disable)\b", low))

    insecure_proto = bool(re.search(r"\b(?:tftp://|ftp://|protocol\s+(?:tftp|ftp|http)\b)\b", low))
    encrypted_xfer = (
        bool(re.search(r"\b(?:sftp://|scp://|https://|protocol\s+(?:scp|sftp|https)|aes-256|gpg|kms|encrypted[-_ ]?backup)\b", low))
        and not insecure_proto
    )

    immutable_offsite = bool(
        re.search(
            r"\b(?:object-lock|immutable|worm\b|offsite|air-gap|git\b|version[-_ ]?control|s3[-_ ]?bucket|vault)\b",
            low,
        )
    )

    golden_drift = bool(
        re.search(
            r"\b(?:golden[-_ ]?(?:config|baseline)|config[-_ ]?drift|drift[-_ ]?detect|compliance[-_ ]?template|diff[-_ ]?alert)\b",
            low,
        )
    )

    plaintext_secret = bool(re.search(r"\b(?:password\s+0\s+\S+|no\s+service\s+password-encryption|plaintext[-_ ]?export)\b", low))
    secret_protected = (
        bool(
            re.search(
                r"\b(?:service\s+password-encryption|password\s+encryption\s+aes|master-key|redact[-_ ]?secrets|type[-_ ]?6|private-data-encryption)\b",
                low,
            )
        )
        and not plaintext_secret
    )

    restore_tested = bool(
        re.search(r"\b(?:restore[-_ ]?test|dr[-_ ]?drill|rollback[-_ ]?verified|rpo|rto|recovery[-_ ]?tested)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "automated_scheduled_config_backups",
            "status": "pass" if auto_backup else "fail",
            "detail": (
                "Automated scheduled or on-commit network configuration backups enabled"
                if auto_backup
                else "Automated scheduled/on-commit config backups missing or disabled"
            ),
        },
        {
            "check": "encrypted_backup_transport_and_storage",
            "status": "pass" if encrypted_xfer else "fail",
            "detail": (
                "Encrypted backup transport (SFTP/SCP/HTTPS) and/or AES/GPG at-rest encryption configured"
                if encrypted_xfer
                else "Plaintext TFTP/FTP backup transport detected or encrypted transport/storage missing"
            ),
        },
        {
            "check": "immutable_or_offsite_versioned_retention",
            "status": "pass" if immutable_offsite else "fail",
            "detail": (
                "Immutable (WORM/Object-Lock), offsite, or Git-versioned backup retention configured"
                if immutable_offsite
                else "No immutable (WORM/Object-Lock), offsite, or version-controlled backup retention detected"
            ),
        },
        {
            "check": "golden_baseline_and_drift_detection",
            "status": "pass" if golden_drift else "warn",
            "detail": (
                "Golden-config baseline and automated drift detection configured"
                if golden_drift
                else "Golden-config baseline or automated drift detection not detected"
            ),
        },
        {
            "check": "secrets_encrypted_in_config_exports",
            "status": "pass" if secret_protected else "warn",
            "detail": (
                "Secrets encrypted (AES/type-6/master-key) or redacted in exported backups"
                if secret_protected
                else "Plaintext secrets detected or config secret encryption/redaction missing"
            ),
        },
        {
            "check": "restore_drill_and_rpo_rto_verified",
            "status": "pass" if restore_tested else "warn",
            "detail": (
                "Backup restore/DR rollback drill and RPO/RTO targets documented/tested"
                if restore_tested
                else "No periodic config restore test or RPO/RTO verification detected"
            ),
        },
    ]

    weights = {
        "automated_scheduled_config_backups": (25, "Enable automated on-commit and daily scheduled config backups (archive/Oxidized/Panorama/FortiManager)."),
        "encrypted_backup_transport_and_storage": (20, "Replace plaintext TFTP/FTP with SCP/SFTP/HTTPS and encrypt backup archives at rest with AES-256/KMS (NIST CP-9)."),
        "immutable_or_offsite_versioned_retention": (20, "Replicate versioned config backups to an offsite immutable (S3 Object-Lock/WORM) or air-gapped vault for ransomware resilience."),
        "golden_baseline_and_drift_detection": (15, "Enforce golden-config templates with automated daily drift alerting (NIST CM-2)."),
        "secrets_encrypted_in_config_exports": (10, "Enable AES/type-6 master-key secret encryption and eliminate plaintext `password 0` in exported configs."),
        "restore_drill_and_rpo_rto_verified": (10, "Run quarterly bare-metal/VM firewall restore drills and verify RPO/RTO recovery targets."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "backup_dr_score": score,
        "backup_dr_grade": _grade(score),
        "ransomware_recovery_ready": auto_backup and encrypted_xfer and immutable_offsite and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_config_backup_dr_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network Config Backup, Drift & Ransomware Recovery Audit (NIST CP-9/CM-2)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Backup & DR Score:** **{res['backup_dr_score']} / 100 ({res['backup_dr_grade']})**",
        f"- **Ransomware Recovery Ready:** `{'YES' if res['ransomware_recovery_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/config-backup-dr/audit")
async def api_network_config_backup_dr_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_config_backup_dr(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/config-backup-dr/audit.md")
async def ui_network_config_backup_dr_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_config_backup_dr(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported network config backup & DR audit ({res['vendor']}, {res['backup_dr_score']}/100)")
    return Response(
        render_config_backup_dr_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-config-backup-dr-audit.md"'},
    )
