"""AWS S3 Wildcard CORS & Static Website Hosting Drift Auditor (sandbox Moto).

Audits S3 buckets via s3.get_bucket_cors and s3.get_bucket_website for wildcard
AllowedOrigins ("*") combined with mutating HTTP methods (PUT/POST/DELETE) and
unintended public static HTTP website hosting endpoints.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_MUTATING_METHODS = {"PUT", "POST", "DELETE"}

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("bucket_name", "S3 bucket name", "text"),
    ("cors_rule_count", "Number of configured CORS rules", "int"),
    ("wildcard_cors_origin", "Whether any CORS rule allows wildcard origin *", "bool"),
    ("wildcard_mutating_cors", "Whether wildcard origin * allows PUT/POST/DELETE", "bool"),
    ("website_enabled", "Whether S3 static HTTP website hosting is enabled", "bool"),
    ("website_index_doc", "Configured static website index document", "text"),
    ("risk_level", "Overall S3 CORS/website perimeter risk level", "enum"),
    ("findings", "List of S3 CORS and website hosting findings", "list"),
]


def evaluate_s3_cors_website(buckets: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate S3 bucket CORS rules and static website configuration."""
    rows: list[dict[str, Any]] = []
    for item in buckets:
        name = str(item.get("bucket_name") or "")
        cors_rules = list(item.get("cors_rules") or [])
        website_cfg = item.get("website") if isinstance(item.get("website"), dict) else None
        findings: list[str] = []

        wildcard_origin = False
        wildcard_mutating = False
        for rule in cors_rules:
            origins = [str(o).strip() for o in (rule.get("AllowedOrigins") or [])]
            methods = {str(m).strip().upper() for m in (rule.get("AllowedMethods") or [])}
            if "*" in origins:
                wildcard_origin = True
                if methods & _MUTATING_METHODS:
                    wildcard_mutating = True

        if wildcard_mutating:
            findings.append("Wildcard CORS AllowedOrigins='*' allows mutating methods (PUT/POST/DELETE)")
        elif wildcard_origin:
            findings.append("Wildcard CORS AllowedOrigins='*' exposes cross-origin bucket reads")

        website_enabled = bool(website_cfg)
        index_doc = ""
        if website_enabled and website_cfg:
            idx = website_cfg.get("IndexDocument")
            if isinstance(idx, dict):
                index_doc = str(idx.get("Suffix") or "")
            findings.append("S3 static website hosting enabled (uses cleartext HTTP endpoint without CloudFront OAC)")

        if wildcard_mutating:
            risk = "high"
        elif website_enabled or wildcard_origin:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "bucket_name": name,
                "cors_rule_count": len(cors_rules),
                "wildcard_cors_origin": wildcard_origin,
                "wildcard_mutating_cors": wildcard_mutating,
                "website_enabled": website_enabled,
                "website_index_doc": index_doc,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_s3_cors_website_sim",
        "mode": "sandbox",
        "bucket_count": len(rows),
        "wildcard_mutating_count": sum(1 for r in rows if r["wildcard_mutating_cors"]),
        "website_enabled_count": sum(1 for r in rows if r["website_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_s3_cors_website(s3_client: Any, bucket_names: list[str] | None = None) -> dict[str, Any]:
    names = list(bucket_names) if bucket_names is not None else [
        str(b.get("Name") or "") for b in (s3_client.list_buckets().get("Buckets") or [])
    ]
    records: list[dict[str, Any]] = []
    for name in names:
        cors_rules: list[dict[str, Any]] = []
        website: dict[str, Any] | None = None
        try:
            cors_rules = list(s3_client.get_bucket_cors(Bucket=name).get("CORSRules") or [])
        except Exception:
            cors_rules = []
        try:
            website = dict(s3_client.get_bucket_website(Bucket=name))
        except Exception:
            website = None
        records.append({"bucket_name": name, "cors_rules": cors_rules, "website": website})
    return evaluate_s3_cors_website(records)


@router.post("/api/v1/network/aws-s3-cors-website/audit")
async def api_aws_s3_cors_website_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    buckets = payload.get("buckets")
    if isinstance(buckets, list):
        return JSONResponse(evaluate_s3_cors_website(buckets))
    return JSONResponse(evaluate_s3_cors_website([]))


@router.get("/network/aws-s3-cors-website/export.md")
async def ui_aws_s3_cors_website_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS S3 Wildcard CORS & Static Website Drift Auditor (sandbox)\n\n"
        "Audits S3 buckets for wildcard CORS mutations and unintended cleartext static website hosting.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
