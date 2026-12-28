"""AWS Amazon MSK Cluster In-Transit TLS & Monitoring Auditor (sandbox Moto).

Audits Amazon MSK clusters via kafka.list_clusters and kafka.describe_cluster
for plaintext ClientBroker transport, disabled InCluster encryption, and default monitoring.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("cluster_name", "Amazon MSK cluster name", "text"),
    ("client_broker_tls", "EncryptionInTransit.ClientBroker mode (TLS, TLS_PLAINTEXT, PLAINTEXT)", "text"),
    ("in_cluster_encrypted", "Whether inter-broker InCluster encryption is enabled", "bool"),
    ("enhanced_monitoring", "MSK EnhancedMonitoring level", "text"),
    ("risk_level", "Overall Amazon MSK cluster security risk level", "enum"),
    ("findings", "List of Amazon MSK encryption and telemetry findings", "list"),
]


def evaluate_msk_clusters(clusters: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in clusters:
        cname = str(item.get("ClusterName") or item.get("cluster_name") or "")
        enc_info = item.get("EncryptionInfo") if isinstance(item.get("EncryptionInfo"), dict) else {}
        in_transit = enc_info.get("EncryptionInTransit") if isinstance(enc_info.get("EncryptionInTransit"), dict) else {}
        cb_mode = str(in_transit.get("ClientBroker") or "PLAINTEXT").upper()
        in_cluster = bool(in_transit.get("InCluster", False))
        mon = str(item.get("EnhancedMonitoring") or "DEFAULT").upper()

        findings: list[str] = []
        if cb_mode != "TLS":
            findings.append(f"MSK cluster '{cname}' permits non-TLS client transport (ClientBroker={cb_mode})")
        if not in_cluster:
            findings.append(f"MSK cluster '{cname}' has inter-broker InCluster encryption disabled")
        if mon == "DEFAULT":
            findings.append(f"MSK cluster '{cname}' uses DEFAULT monitoring (enable PER_BROKER or PER_TOPIC_PER_BROKER)")

        if cb_mode != "TLS" or not in_cluster:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "cluster_name": cname,
            "client_broker_tls": cb_mode,
            "in_cluster_encrypted": in_cluster,
            "enhanced_monitoring": mon,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_msk_cluster_tls_enc_sim",
        "mode": "sandbox",
        "cluster_count": len(rows),
        "plaintext_count": sum(1 for r in rows if r["client_broker_tls"] != "TLS"),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_msk_clusters(kafka_client: Any) -> dict[str, Any]:
    summaries = kafka_client.list_clusters().get("ClusterInfoList", [])
    detailed = [
        kafka_client.describe_cluster(ClusterArn=c["ClusterArn"]).get("ClusterInfo", c)
        for c in summaries
        if c.get("ClusterArn")
    ]
    return evaluate_msk_clusters(detailed)


@router.post("/api/v1/network/aws-msk-cluster-tls-enc/audit")
async def api_aws_msk_cluster_tls_enc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    clusters = payload.get("clusters") if isinstance(payload, dict) and isinstance(payload.get("clusters"), list) else []
    return JSONResponse(evaluate_msk_clusters(clusters))


@router.get("/network/aws-msk-cluster-tls-enc/report.md")
async def ui_aws_msk_cluster_tls_enc_markdown() -> PlainTextResponse:
    sample = evaluate_msk_clusters([
        {"ClusterName": "msk-prod", "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS", "InCluster": True}}, "EnhancedMonitoring": "PER_BROKER"}
    ])
    lines = ["# AWS Amazon MSK TLS Encryption Audit (sandbox)", "", "| Cluster | ClientBroker | InCluster | Monitoring | Risk |", "| --- | --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['cluster_name']} | {r['client_broker_tls']} | {r['in_cluster_encrypted']} | {r['enhanced_monitoring']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
