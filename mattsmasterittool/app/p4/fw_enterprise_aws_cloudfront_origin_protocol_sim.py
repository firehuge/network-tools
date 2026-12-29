"""AWS CloudFront Origin Protocol Auditor (sandbox Moto).

Audits CloudFront distributions via cloudfront.list_distributions for custom
origins whose OriginProtocolPolicy is http-only, which sends origin traffic
in cleartext.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("distribution_id", "CloudFront distribution ID", "text"),
    ("origin_count", "Number of origins on the distribution", "int"),
    ("http_only_origins", "Origin IDs whose origin protocol policy is http-only", "list"),
    ("risk_level", "Overall CloudFront origin protocol risk level", "enum"),
    ("findings", "List of CloudFront origin protocol findings", "list"),
]


def _origins(dist: dict[str, Any]) -> list[dict[str, Any]]:
    cfg = dist.get("DistributionConfig") if isinstance(dist.get("DistributionConfig"), dict) else dist
    origins = cfg.get("Origins") if isinstance(cfg.get("Origins"), dict) else {}
    items = origins.get("Items") if isinstance(origins.get("Items"), list) else []
    return [o for o in items if isinstance(o, dict)]


def evaluate_cloudfront_origin_protocol(distributions: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for dist in distributions:
        if not isinstance(dist, dict):
            continue
        dist_id = str(dist.get("Id") or dist.get("distribution_id") or "")
        origins = _origins(dist)
        http_only: list[str] = []
        for origin in origins:
            custom = origin.get("CustomOriginConfig") if isinstance(origin.get("CustomOriginConfig"), dict) else {}
            policy = str(custom.get("OriginProtocolPolicy") or "").lower()
            if policy == "http-only":
                http_only.append(str(origin.get("Id") or ""))
        findings: list[str] = []
        if http_only:
            findings.append(f"CloudFront distribution '{dist_id}' has http-only origin(s): {', '.join(http_only)}")
        rows.append({
            "distribution_id": dist_id,
            "origin_count": len(origins),
            "http_only_origins": http_only,
            "risk_level": "high" if http_only else "pass",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_cloudfront_origin_protocol_sim",
        "mode": "sandbox",
        "distribution_count": len(rows),
        "http_only_count": sum(1 for r in rows if r["http_only_origins"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_cloudfront_origin_protocol(cloudfront_client: Any) -> dict[str, Any]:
    items = cloudfront_client.list_distributions().get("DistributionList", {}).get("Items", [])
    return evaluate_cloudfront_origin_protocol(items if isinstance(items, list) else [])


@router.post("/api/v1/network/aws-cloudfront-origin-protocol/audit")
async def api_aws_cloudfront_origin_protocol_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    dists = payload.get("distributions") if isinstance(payload, dict) and isinstance(payload.get("distributions"), list) else []
    return JSONResponse(evaluate_cloudfront_origin_protocol(dists))


@router.get("/network/aws-cloudfront-origin-protocol/report.md")
async def ui_aws_cloudfront_origin_protocol_markdown() -> PlainTextResponse:
    sample = evaluate_cloudfront_origin_protocol([{"Id": "DEXAMPLE", "Origins": {"Items": [{"Id": "o1", "CustomOriginConfig": {"OriginProtocolPolicy": "https-only"}}]}}])
    lines = ["# AWS CloudFront Origin Protocol Audit (sandbox)", "", "| Distribution | Origins | HTTP-Only Origins | Risk |", "| --- | ---: | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['distribution_id']} | {r['origin_count']} | {', '.join(r['http_only_origins']) or '-'} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
