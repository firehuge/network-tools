"""AWS MemoryDB TLS, Snapshot Retention & Open ACL Auditor (sandbox Moto).

Audits MemoryDB clusters via memorydb.describe_clusters for disabled in-transit
TLS, zero automatic snapshot retention, and use of the permissive open-access ACL.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("cluster_name", "MemoryDB cluster name", "text"),
    ("tls_enabled", "Whether in-transit TLS encryption is enabled", "bool"),
    ("snapshot_retention_days", "Automatic snapshot retention limit in days", "int"),
    ("acl_name", "MemoryDB ACL attached to the cluster", "text"),
    ("risk_level", "Overall MemoryDB cluster security risk level", "enum"),
    ("findings", "List of MemoryDB TLS, retention and ACL findings", "list"),
]


def evaluate_memorydb_clusters(clusters: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in clusters:
        if not isinstance(item, dict):
            continue
        cname = str(item.get("Name") or item.get("cluster_name") or "")
        tls = bool(item.get("TLSEnabled", False))
        try:
            retention = int(item.get("SnapshotRetentionLimit", 0) or 0)
        except (TypeError, ValueError):
            retention = 0
        acl = str(item.get("ACLName") or "")

        findings: list[str] = []
        if not tls:
            findings.append(f"MemoryDB cluster '{cname}' has in-transit TLS disabled")
        if retention <= 0:
            findings.append(f"MemoryDB cluster '{cname}' has automatic snapshot retention disabled")
        if acl.lower() == "open-access":
            findings.append(f"MemoryDB cluster '{cname}' uses the permissive 'open-access' ACL")

        if not tls:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "cluster_name": cname,
            "tls_enabled": tls,
            "snapshot_retention_days": retention,
            "acl_name": acl,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_memorydb_tls_snapshot_sim",
        "mode": "sandbox",
        "cluster_count": len(rows),
        "tls_disabled_count": sum(1 for r in rows if not r["tls_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_memorydb_clusters(memorydb_client: Any) -> dict[str, Any]:
    clusters = memorydb_client.describe_clusters().get("Clusters", [])
    return evaluate_memorydb_clusters(clusters)


@router.post("/api/v1/network/aws-memorydb-tls-snapshot/audit")
async def api_aws_memorydb_tls_snapshot_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    clusters = payload.get("clusters") if isinstance(payload, dict) and isinstance(payload.get("clusters"), list) else []
    return JSONResponse(evaluate_memorydb_clusters(clusters))


@router.get("/network/aws-memorydb-tls-snapshot/report.md")
async def ui_aws_memorydb_tls_snapshot_markdown() -> PlainTextResponse:
    sample = evaluate_memorydb_clusters([
        {"Name": "cache-prod", "TLSEnabled": True, "SnapshotRetentionLimit": 7, "ACLName": "app-acl"}
    ])
    lines = ["# AWS MemoryDB TLS & Snapshot Audit (sandbox)", "", "| Cluster | TLS | Snapshot Days | ACL | Risk |", "| --- | --- | ---: | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['cluster_name']} | {r['tls_enabled']} | {r['snapshot_retention_days']} | {r['acl_name']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
