"""AWS Neptune Graph DB Cluster Encryption & Deletion Protection Auditor (sandbox Moto).

Audits Amazon Neptune clusters via neptune.describe_db_clusters for unencrypted
storage at rest, disabled deletion protection, and short backup retention.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("cluster_id", "Neptune cluster identifier", "text"),
    ("storage_encrypted", "Whether Neptune storage encryption at rest is enabled", "bool"),
    ("deletion_protection", "Whether Neptune deletion protection is enabled", "bool"),
    ("backup_retention_days", "Automated backup retention period in days", "int"),
    ("risk_level", "Overall Neptune cluster security risk level", "enum"),
    ("findings", "List of Neptune cluster security findings", "list"),
]


def evaluate_neptune_clusters(clusters: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in clusters:
        cid = str(item.get("DBClusterIdentifier") or item.get("cluster_id") or "")
        enc = bool(item.get("StorageEncrypted", False))
        del_prot = bool(item.get("DeletionProtection", False))
        try:
            ret_days = int(item.get("BackupRetentionPeriod") or 0)
        except (TypeError, ValueError):
            ret_days = 0

        findings: list[str] = []
        if not enc:
            findings.append(f"Neptune cluster '{cid}' does not have StorageEncrypted enabled")
        if not del_prot:
            findings.append(f"Neptune cluster '{cid}' has DeletionProtection disabled")
        if ret_days < 7:
            findings.append(f"BackupRetentionPeriod is {ret_days}d (<7d minimum enterprise recovery window)")

        if not enc:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "cluster_id": cid,
            "storage_encrypted": enc,
            "deletion_protection": del_prot,
            "backup_retention_days": ret_days,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_neptune_cluster_enc_sim",
        "mode": "sandbox",
        "cluster_count": len(rows),
        "unencrypted_count": sum(1 for r in rows if not r["storage_encrypted"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_neptune_clusters(neptune_client: Any) -> dict[str, Any]:
    clusters = neptune_client.describe_db_clusters().get("DBClusters", [])
    return evaluate_neptune_clusters(clusters)


@router.post("/api/v1/network/aws-neptune-cluster-enc/audit")
async def api_aws_neptune_cluster_enc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    clusters = payload.get("clusters") if isinstance(payload, dict) and isinstance(payload.get("clusters"), list) else []
    return JSONResponse(evaluate_neptune_clusters(clusters))


@router.get("/network/aws-neptune-cluster-enc/report.md")
async def ui_aws_neptune_cluster_enc_markdown() -> PlainTextResponse:
    sample = evaluate_neptune_clusters([
        {"DBClusterIdentifier": "neptune-prod", "StorageEncrypted": True, "DeletionProtection": True, "BackupRetentionPeriod": 7}
    ])
    lines = ["# AWS Neptune Cluster Encryption Audit (sandbox)", "", "| Cluster | Encrypted | Deletion Protection | Backup Days | Risk |", "| --- | --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['cluster_id']} | {r['storage_encrypted']} | {r['deletion_protection']} | {r['backup_retention_days']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
