"""AWS SSM Document Public Sharing Auditor (sandbox Moto).

Audits self-owned Systems Manager documents via ssm.list_documents and
ssm.describe_document_permission for documents shared with all accounts.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("document_name", "SSM document name", "text"),
    ("shared_with_all", "Whether the document is shared with all accounts", "bool"),
    ("shared_account_count", "Number of accounts the document is shared with", "int"),
    ("risk_level", "Overall SSM document sharing risk level", "enum"),
    ("findings", "List of SSM document sharing findings", "list"),
]


def evaluate_ssm_documents(documents: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        name = str(doc.get("Name") or doc.get("document_name") or "")
        accounts = doc.get("AccountIds") if isinstance(doc.get("AccountIds"), list) else []
        shared_all = any(str(a).lower() == "all" for a in accounts)
        findings: list[str] = []
        if shared_all:
            findings.append(f"SSM document '{name}' is shared with all AWS accounts")
        rows.append({
            "document_name": name,
            "shared_with_all": shared_all,
            "shared_account_count": len(accounts),
            "risk_level": "high" if shared_all else "pass",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_ssm_document_share_sim",
        "mode": "sandbox",
        "document_count": len(rows),
        "public_share_count": sum(1 for r in rows if r["shared_with_all"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_ssm_document_share(ssm_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Filters": [{"Key": "Owner", "Values": ["Self"]}]}
        if token:
            kwargs["NextToken"] = token
        page = ssm_client.list_documents(**kwargs)
        for doc in page.get("DocumentIdentifiers", []):
            name = doc.get("Name")
            accounts: list[Any] = []
            if name:
                try:
                    accounts = ssm_client.describe_document_permission(Name=name, PermissionType="Share").get("AccountIds", [])
                except Exception:
                    accounts = []
            detailed.append({"Name": name, "AccountIds": accounts})
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_ssm_documents(detailed)


@router.post("/api/v1/network/aws-ssm-document-share/audit")
async def api_aws_ssm_document_share_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    documents = payload.get("documents") if isinstance(payload, dict) and isinstance(payload.get("documents"), list) else []
    return JSONResponse(evaluate_ssm_documents(documents))


@router.get("/network/aws-ssm-document-share/report.md")
async def ui_aws_ssm_document_share_markdown() -> PlainTextResponse:
    sample = evaluate_ssm_documents([{"Name": "doc-private", "AccountIds": []}])
    lines = ["# AWS SSM Document Sharing Audit (sandbox)", "", "| Document | Shared With All | Shared Accounts | Risk |", "| --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['document_name']} | {r['shared_with_all']} | {r['shared_account_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
