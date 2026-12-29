"""AWS CloudFront Origin Shield Auditor (sandbox Moto).

Audits CloudFront distributions via cloudfront.list_distributions for origins
that do not have Origin Shield enabled.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("distribution_id", "CloudFront distribution ID", "text"),
    ("origin_count", "Number of origins on the distribution", "int"),
    ("origins_without_shield", "Origin IDs that do not have Origin Shield enabled", "list"),
    ("risk_level", "Overall CloudFront Origin Shield risk level", "enum"),
    ("findings", "List of CloudFront Origin Shield findings", "list"),
]


def _origins(dist: dict[str, Any]) -> list[dict[str, Any]]:
    cfg = dist.get("DistributionConfig") if isinstance(dist.get("DistributionConfig"), dict) else dist
    origins = cfg.get("Origins") if isinstance(cfg.get("Origins"), dict) else {}
    items = origins.get("Items") if isinstance(origins.get("Items"), list) else []
    return [o for o in items if isinstance(o, dict)]


def evaluate_cloudfront_origin_shield(distributions: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for dist in distributions:
        if not isinstance(dist, dict):
            continue
        dist_id = str(dist.get("Id") or dist.get("distribution_id") or "")
        origins = _origins(dist)
        missing: list[str] = []
        for origin in origins:
            shield = origin.get("OriginShield") if isinstance(origin.get("OriginShield"), dict) else {}
            if not bool(shield.get("Enabled")):
                missing.append(str(origin.get("Id") or ""))
        findings: list[str] = []
        if missing:
            findings.append(f"CloudFront distribution '{dist_id}' has origin(s) without Origin Shield: {', '.join(missing)}")
        rows.append({
            "distribution_id": dist_id,
            "origin_count": len(origins),
            "origins_without_shield": missing,
            "risk_level": "medium" if missing else "pass",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_cloudfront_origin_shield_sim",
        "mode": "sandbox",
        "distribution_count": len(rows),
        "unshielded_count": sum(1 for r in rows if r["origins_without_shield"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_cloudfront_origin_shield(cloudfront_client: Any) -> dict[str, Any]:
    items = cloudfront_client.list_distributions().get("DistributionList", {}).get("Items", [])
    return evaluate_cloudfront_origin_shield(items if isinstance(items, list) else [])


@router.post("/api/v1/network/aws-cloudfront-origin-shield/audit")
async def api_aws_cloudfront_origin_shield_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    dists = payload.get("distributions") if isinstance(payload, dict) and isinstance(payload.get("distributions"), list) else []
    return JSONResponse(evaluate_cloudfront_origin_shield(dists))


@router.get("/network/aws-cloudfront-origin-shield/report.md")
async def ui_aws_cloudfront_origin_shield_markdown() -> PlainTextResponse:
    sample = evaluate_cloudfront_origin_shield([{"Id": "DEXAMPLE", "Origins": {"Items": [{"Id": "o1", "OriginShield": {"Enabled": True}}]}}])
    lines = ["# AWS CloudFront Origin Shield Audit (sandbox)", "", "| Distribution | Origins | Unshielded | Risk |", "| --- | ---: | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['distribution_id']} | {r['origin_count']} | {', '.join(r['origins_without_shield']) or '-'} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
