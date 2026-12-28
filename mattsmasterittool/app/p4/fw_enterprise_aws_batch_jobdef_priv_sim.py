"""AWS Batch Job Definition Privileged Container & RootFS Auditor (sandbox Moto).

Audits AWS Batch container job definitions via batch.describe_job_definitions for
privileged=True escalation risk and writable container root filesystems.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("job_definition_name", "AWS Batch job definition name", "text"),
    ("image", "Container image reference", "text"),
    ("privileged", "Whether containerProperties.privileged is True", "bool"),
    ("readonly_root_fs", "Whether containerProperties.readonlyRootFilesystem is True", "bool"),
    ("risk_level", "Overall Batch job definition security risk level", "enum"),
    ("findings", "List of AWS Batch container hardening findings", "list"),
]


def evaluate_batch_job_definitions(job_defs: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in job_defs:
        jname = str(item.get("jobDefinitionName") or item.get("job_definition_name") or "")
        cprops = item.get("containerProperties") if isinstance(item.get("containerProperties"), dict) else {}
        image = str(cprops.get("image") or "")
        priv = bool(cprops.get("privileged", False))
        ro_fs = bool(cprops.get("readonlyRootFilesystem", False))

        findings: list[str] = []
        if priv:
            findings.append(f"Batch job definition '{jname}' runs with privileged=True (container escape risk)")
        if not ro_fs:
            findings.append(f"Batch job definition '{jname}' allows writable root filesystem (readonlyRootFilesystem=False)")
        if image.endswith(":latest"):
            findings.append(f"Batch job definition '{jname}' uses mutable ':latest' image tag")

        if priv:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "job_definition_name": jname,
            "image": image,
            "privileged": priv,
            "readonly_root_fs": ro_fs,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_batch_jobdef_priv_sim",
        "mode": "sandbox",
        "job_definition_count": len(rows),
        "privileged_count": sum(1 for r in rows if r["privileged"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_batch_job_definitions(batch_client: Any) -> dict[str, Any]:
    job_defs = batch_client.describe_job_definitions().get("jobDefinitions", [])
    return evaluate_batch_job_definitions(job_defs)


@router.post("/api/v1/network/aws-batch-jobdef-priv/audit")
async def api_aws_batch_jobdef_priv_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    job_defs = payload.get("job_definitions") if isinstance(payload, dict) and isinstance(payload.get("job_definitions"), list) else []
    return JSONResponse(evaluate_batch_job_definitions(job_defs))


@router.get("/network/aws-batch-jobdef-priv/report.md")
async def ui_aws_batch_jobdef_priv_markdown() -> PlainTextResponse:
    sample = evaluate_batch_job_definitions([
        {"jobDefinitionName": "etl-hardened", "containerProperties": {"image": "alpine:3.20", "privileged": False, "readonlyRootFilesystem": True}}
    ])
    lines = ["# AWS Batch Job Definition Hardening Audit (sandbox)", "", "| Job Definition | Image | Privileged | ReadOnly RootFS | Risk |", "| --- | --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['job_definition_name']} | {r['image']} | {r['privileged']} | {r['readonly_root_fs']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
