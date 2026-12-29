"""AWS Route 53 Resolver DNSSEC Validation Auditor (sandbox Moto).

Audits per-VPC Route 53 Resolver DNSSEC validation via
route53resolver.list_resolver_dnssec_configs for VPCs whose DNSSEC
validation status is not ENABLED.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("resource_id", "VPC resource ID the Resolver DNSSEC config applies to", "text"),
    ("validation_status", "Resolver DNSSEC validation status", "text"),
    ("dnssec_validation_enabled", "Whether Resolver DNSSEC validation is enabled", "bool"),
    ("risk_level", "Overall Route 53 Resolver DNSSEC risk level", "enum"),
    ("findings", "List of Route 53 Resolver DNSSEC findings", "list"),
]


def evaluate_resolver_dnssec_configs(configs: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        rid = str(cfg.get("ResourceId") or cfg.get("resource_id") or "")
        status = str(cfg.get("ValidationStatus") or cfg.get("validation_status") or "").upper()
        enabled = status == "ENABLED"
        findings: list[str] = []
        if not enabled:
            findings.append(f"Route 53 Resolver DNSSEC validation for '{rid}' is {status or 'unset'}; enable DNSSEC validation")
        rows.append({
            "resource_id": rid,
            "validation_status": status or "unset",
            "dnssec_validation_enabled": enabled,
            "risk_level": "pass" if enabled else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_route53resolver_dnssec_sim",
        "mode": "sandbox",
        "config_count": len(rows),
        "dnssec_disabled_count": sum(1 for r in rows if not r["dnssec_validation_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_route53resolver_dnssec(resolver_client: Any) -> dict[str, Any]:
    configs: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"NextToken": token} if token else {}
        page = resolver_client.list_resolver_dnssec_configs(**kwargs)
        got = page.get("ResolverDnssecConfigs", [])
        configs.extend(got if isinstance(got, list) else [])
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_resolver_dnssec_configs(configs)


@router.post("/api/v1/network/aws-route53resolver-dnssec/audit")
async def api_aws_route53resolver_dnssec_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    configs = payload.get("configs") if isinstance(payload, dict) and isinstance(payload.get("configs"), list) else []
    return JSONResponse(evaluate_resolver_dnssec_configs(configs))


@router.get("/network/aws-route53resolver-dnssec/report.md")
async def ui_aws_route53resolver_dnssec_markdown() -> PlainTextResponse:
    sample = evaluate_resolver_dnssec_configs([{"ResourceId": "vpc-example", "ValidationStatus": "ENABLED"}])
    lines = ["# AWS Route 53 Resolver DNSSEC Validation Audit (sandbox)", "", "| VPC | Validation Status | Enabled | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['resource_id']} | {r['validation_status']} | {r['dnssec_validation_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
