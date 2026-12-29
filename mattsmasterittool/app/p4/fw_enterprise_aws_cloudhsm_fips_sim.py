"""AWS CloudHSM v2 Cluster FIPS Mode Auditor (sandbox Moto).

Audits CloudHSM v2 clusters via cloudhsmv2.describe_clusters for clusters that
are not running in FIPS mode and clusters whose HSM placement spans fewer than
two availability zones.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("cluster_id", "CloudHSM cluster ID", "text"),
    ("hsm_type", "CloudHSM instance type", "text"),
    ("fips_mode", "Whether the cluster mode is FIPS", "bool"),
    ("az_count", "Number of availability zones with HSM subnet mappings", "int"),
    ("risk_level", "Overall CloudHSM cluster security risk level", "enum"),
    ("findings", "List of CloudHSM cluster mode and placement findings", "list"),
]


def evaluate_cloudhsm_clusters(clusters: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for c in clusters:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("ClusterId") or c.get("cluster_id") or "")
        htype = str(c.get("HsmType") or "")
        mode = str(c.get("Mode") or "").upper()
        fips = mode == "FIPS"
        mapping = c.get("SubnetMapping") if isinstance(c.get("SubnetMapping"), dict) else {}
        azs = len(mapping)

        findings: list[str] = []
        if not fips:
            findings.append(f"CloudHSM cluster '{cid}' is not in FIPS mode (Mode={mode or 'unset'})")
        if azs < 2:
            findings.append(f"CloudHSM cluster '{cid}' HSM placement spans fewer than 2 availability zones ({azs} found)")

        if not fips:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "cluster_id": cid,
            "hsm_type": htype,
            "fips_mode": fips,
            "az_count": azs,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_cloudhsm_fips_sim",
        "mode": "sandbox",
        "cluster_count": len(rows),
        "non_fips_count": sum(1 for r in rows if not r["fips_mode"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_cloudhsm_clusters(cloudhsm_client: Any) -> dict[str, Any]:
    clusters: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = cloudhsm_client.describe_clusters(**kwargs)
        clusters.extend(page.get("Clusters", []))
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_cloudhsm_clusters(clusters)


@router.post("/api/v1/network/aws-cloudhsm-fips/audit")
async def api_aws_cloudhsm_fips_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    clusters = payload.get("clusters") if isinstance(payload, dict) and isinstance(payload.get("clusters"), list) else []
    return JSONResponse(evaluate_cloudhsm_clusters(clusters))


@router.get("/network/aws-cloudhsm-fips/report.md")
async def ui_aws_cloudhsm_fips_markdown() -> PlainTextResponse:
    sample = evaluate_cloudhsm_clusters([
        {"ClusterId": "cluster-sample", "HsmType": "hsm2m.medium", "Mode": "FIPS", "SubnetMapping": {"us-east-1a": "subnet-0123", "us-east-1b": "subnet-0456"}}
    ])
    lines = ["# AWS CloudHSM FIPS Mode Audit (sandbox)", "", "| Cluster | Type | FIPS | AZs | Risk |", "| --- | --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['cluster_id']} | {r['hsm_type']} | {r['fips_mode']} | {r['az_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
