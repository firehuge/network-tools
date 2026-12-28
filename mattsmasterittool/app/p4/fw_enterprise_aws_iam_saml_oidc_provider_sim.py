"""AWS IAM OIDC Identity Provider Federation Hygiene Auditor (sandbox Moto).

Audits IAM OpenID Connect identity providers via iam.list_open_id_connect_providers
and iam.get_open_id_connect_provider for missing/wildcard client IDs, missing TLS
thumbprints, and non-HTTPS issuer URLs (NIST IA-8).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("provider_arn", "IAM OIDC Provider ARN", "text"),
    ("issuer_url", "OIDC issuer URL", "text"),
    ("client_id_count", "Number of allowed OIDC audience client IDs", "int"),
    ("thumbprint_count", "Number of pinned root CA SHA-1 thumbprints", "int"),
    ("has_wildcard_client", "Whether wildcard * is present in ClientIDList", "bool"),
    ("risk_level", "Overall IAM OIDC federation risk level", "enum"),
    ("findings", "List of IAM OIDC provider security findings", "list"),
]


def evaluate_iam_oidc_providers(providers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for p in providers:
        arn = str(p.get("provider_arn") or "")
        url = str(p.get("Url") or p.get("issuer_url") or "")
        clients = [str(c) for c in (p.get("ClientIDList") or [])]
        thumbs = [str(t) for t in (p.get("ThumbprintList") or [])]
        findings: list[str] = []

        wildcard_client = "*" in clients
        if url.lower().startswith("http://"):
            findings.append(f"OIDC issuer URL uses cleartext HTTP: {url}")
        if not clients:
            findings.append("OIDC provider has empty ClientIDList (audience validation absent)")
        if wildcard_client:
            findings.append("OIDC provider allows wildcard '*' in ClientIDList")
        if not thumbs:
            findings.append("OIDC provider has no pinned CA thumbprints")
        elif any(len(t) != 40 for t in thumbs):
            findings.append("OIDC provider contains malformed thumbprint length (expected 40 hex chars)")

        if wildcard_client or url.lower().startswith("http://") or not clients:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "provider_arn": arn,
                "issuer_url": url,
                "client_id_count": len(clients),
                "thumbprint_count": len(thumbs),
                "has_wildcard_client": wildcard_client,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_iam_saml_oidc_provider_sim",
        "mode": "sandbox",
        "provider_count": len(rows),
        "wildcard_client_count": sum(1 for r in rows if r["has_wildcard_client"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_iam_oidc_providers(iam_client: Any) -> dict[str, Any]:
    listed = list(iam_client.list_open_id_connect_providers().get("OpenIDConnectProviderList") or [])
    records: list[dict[str, Any]] = []
    for entry in listed:
        arn = str(entry.get("Arn") or "")
        detail = dict(iam_client.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)) if arn else {}
        detail["provider_arn"] = arn
        records.append(detail)
    return evaluate_iam_oidc_providers(records)


@router.post("/api/v1/network/aws-iam-oidc-provider/audit")
async def api_aws_iam_oidc_provider_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    provs = payload.get("providers")
    if isinstance(provs, list):
        return JSONResponse(evaluate_iam_oidc_providers(provs))
    return JSONResponse(evaluate_iam_oidc_providers([]))


@router.get("/network/aws-iam-oidc-provider/export.md")
async def ui_aws_iam_oidc_provider_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS IAM OIDC Identity Provider Federation Auditor (sandbox)\n\n"
        "Audits IAM OIDC providers for audience client-ID restrictions, TLS thumbprints, and HTTPS issuer hygiene.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
