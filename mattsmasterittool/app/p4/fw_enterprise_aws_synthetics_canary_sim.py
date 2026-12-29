"""AWS CloudWatch Synthetics Canary VPC & Artifact Encryption Auditor (sandbox Moto).

Audits CloudWatch Synthetics canaries via synthetics.describe_canaries for
canaries that do not run inside a VPC and canaries whose S3 artifacts are not
encrypted with SSE-KMS.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("canary_name", "Synthetics canary name", "text"),
    ("vpc_attached", "Whether the canary runs inside a VPC", "bool"),
    ("artifact_sse_kms", "Whether canary artifacts use SSE-KMS encryption", "bool"),
    ("risk_level", "Overall Synthetics canary security risk level", "enum"),
    ("findings", "List of Synthetics canary VPC and encryption findings", "list"),
]


def evaluate_synthetics_canaries(canaries: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in canaries:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or item.get("canary_name") or "")
        vpc = item.get("VpcConfig") if isinstance(item.get("VpcConfig"), dict) else {}
        subnets = vpc.get("SubnetIds") if isinstance(vpc.get("SubnetIds"), list) else []
        vpc_ok = bool(subnets)
        art = item.get("ArtifactConfig") if isinstance(item.get("ArtifactConfig"), dict) else {}
        enc = art.get("S3Encryption") if isinstance(art.get("S3Encryption"), dict) else {}
        kms_ok = str(enc.get("EncryptionMode") or "").upper() == "SSE_KMS"

        findings: list[str] = []
        if not vpc_ok:
            findings.append(f"Synthetics canary '{name}' does not run inside a VPC")
        if not kms_ok:
            findings.append(f"Synthetics canary '{name}' artifacts are not encrypted with SSE-KMS")

        if not vpc_ok and not kms_ok:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "canary_name": name,
            "vpc_attached": vpc_ok,
            "artifact_sse_kms": kms_ok,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_synthetics_canary_sim",
        "mode": "sandbox",
        "canary_count": len(rows),
        "no_vpc_count": sum(1 for r in rows if not r["vpc_attached"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_synthetics_canaries(synthetics_client: Any) -> dict[str, Any]:
    canaries: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = synthetics_client.describe_canaries(**kwargs)
        canaries.extend(page.get("Canaries", []))
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_synthetics_canaries(canaries)


@router.post("/api/v1/network/aws-synthetics-canary/audit")
async def api_aws_synthetics_canary_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    canaries = payload.get("canaries") if isinstance(payload, dict) and isinstance(payload.get("canaries"), list) else []
    return JSONResponse(evaluate_synthetics_canaries(canaries))


@router.get("/network/aws-synthetics-canary/report.md")
async def ui_aws_synthetics_canary_markdown() -> PlainTextResponse:
    sample = evaluate_synthetics_canaries([
        {"Name": "canary-vpc", "VpcConfig": {"SubnetIds": ["subnet-0123"]}, "ArtifactConfig": {"S3Encryption": {"EncryptionMode": "SSE_KMS"}}}
    ])
    lines = ["# AWS Synthetics Canary Audit (sandbox)", "", "| Canary | VPC | SSE-KMS | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['canary_name']} | {r['vpc_attached']} | {r['artifact_sse_kms']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
