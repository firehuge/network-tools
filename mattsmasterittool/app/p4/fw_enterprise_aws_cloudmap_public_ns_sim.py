"""AWS Cloud Map Public DNS Namespace Auditor (sandbox Moto).

Audits AWS Cloud Map namespaces via servicediscovery.list_namespaces for
public DNS namespaces, which publish service discovery records on the internet.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("namespace_name", "Cloud Map namespace name", "text"),
    ("namespace_type", "Namespace type (DNS_PUBLIC, DNS_PRIVATE, or HTTP)", "text"),
    ("public_dns", "Whether the namespace is a public DNS namespace", "bool"),
    ("risk_level", "Overall Cloud Map namespace exposure risk level", "enum"),
    ("findings", "List of Cloud Map namespace findings", "list"),
]


def evaluate_cloudmap_namespaces(namespaces: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for ns in namespaces:
        if not isinstance(ns, dict):
            continue
        name = str(ns.get("Name") or ns.get("namespace_name") or "")
        kind = str(ns.get("Type") or ns.get("namespace_type") or "").upper()
        public = kind == "DNS_PUBLIC"
        findings: list[str] = []
        if public:
            findings.append(f"Cloud Map namespace '{name}' is a public DNS namespace")
        rows.append({
            "namespace_name": name,
            "namespace_type": kind,
            "public_dns": public,
            "risk_level": "medium" if public else "pass",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_cloudmap_public_ns_sim",
        "mode": "sandbox",
        "namespace_count": len(rows),
        "public_namespace_count": sum(1 for r in rows if r["public_dns"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_cloudmap_namespaces(sd_client: Any) -> dict[str, Any]:
    namespaces = sd_client.list_namespaces().get("Namespaces", [])
    return evaluate_cloudmap_namespaces(namespaces if isinstance(namespaces, list) else [])


@router.post("/api/v1/network/aws-cloudmap-public-ns/audit")
async def api_aws_cloudmap_public_ns_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    namespaces = payload.get("namespaces") if isinstance(payload, dict) and isinstance(payload.get("namespaces"), list) else []
    return JSONResponse(evaluate_cloudmap_namespaces(namespaces))


@router.get("/network/aws-cloudmap-public-ns/report.md")
async def ui_aws_cloudmap_public_ns_markdown() -> PlainTextResponse:
    sample = evaluate_cloudmap_namespaces([{"Name": "private.example.com", "Type": "DNS_PRIVATE"}])
    lines = ["# AWS Cloud Map Public DNS Namespace Audit (sandbox)", "", "| Namespace | Type | Public DNS | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['namespace_name']} | {r['namespace_type']} | {r['public_dns']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
