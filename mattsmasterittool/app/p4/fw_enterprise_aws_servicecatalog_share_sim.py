"""AWS Service Catalog Portfolio Share Auditor (sandbox Moto).

Audits Service Catalog portfolios via servicecatalog.list_portfolios and
servicecatalog.describe_portfolio_shares for portfolios shared directly with
external AWS accounts, and reports organization-level shares.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("portfolio_name", "Service Catalog portfolio display name", "text"),
    ("account_share_count", "Number of direct AWS account shares", "int"),
    ("org_share_count", "Number of organization or OU shares", "int"),
    ("shared_accounts", "AWS account IDs the portfolio is shared with", "list"),
    ("risk_level", "Overall Service Catalog portfolio share risk level", "enum"),
    ("findings", "List of Service Catalog portfolio share findings", "list"),
]


def evaluate_servicecatalog_portfolios(portfolios: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in portfolios:
        if not isinstance(item, dict):
            continue
        name = str(item.get("DisplayName") or item.get("portfolio_name") or item.get("Id") or "")
        acct_shares = item.get("AccountShares") if isinstance(item.get("AccountShares"), list) else []
        org_shares = item.get("OrgShares") if isinstance(item.get("OrgShares"), list) else []
        accounts = [str(s.get("PrincipalId") or "") for s in acct_shares if isinstance(s, dict)]

        findings: list[str] = []
        if accounts:
            findings.append(f"Service Catalog portfolio '{name}' is shared directly with {len(accounts)} AWS account(s); prefer organization sharing")

        rows.append({
            "portfolio_name": name,
            "account_share_count": len(accounts),
            "org_share_count": len([s for s in org_shares if isinstance(s, dict)]),
            "shared_accounts": accounts,
            "risk_level": "medium" if accounts else "pass",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_servicecatalog_share_sim",
        "mode": "sandbox",
        "portfolio_count": len(rows),
        "account_shared_count": sum(1 for r in rows if r["account_share_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def _shares(sc_client: Any, portfolio_id: str, share_type: str) -> list[dict[str, Any]]:
    try:
        return sc_client.describe_portfolio_shares(PortfolioId=portfolio_id, Type=share_type).get("PortfolioShareDetails", [])
    except Exception:
        return []


def audit_aws_servicecatalog_portfolios(sc_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"PageToken": token} if token else {}
        page = sc_client.list_portfolios(**kwargs)
        for p in page.get("PortfolioDetails", []):
            pid = p.get("Id")
            acct = _shares(sc_client, pid, "ACCOUNT") if pid else []
            org: list[dict[str, Any]] = []
            if pid:
                for t in ("ORGANIZATION", "ORGANIZATIONAL_UNIT", "ORGANIZATION_MEMBER_ACCOUNT"):
                    org.extend(_shares(sc_client, pid, t))
            detailed.append({**p, "AccountShares": acct, "OrgShares": org})
        token = page.get("NextPageToken")
        if not token:
            break
    return evaluate_servicecatalog_portfolios(detailed)


@router.post("/api/v1/network/aws-servicecatalog-share/audit")
async def api_aws_servicecatalog_share_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    portfolios = payload.get("portfolios") if isinstance(payload, dict) and isinstance(payload.get("portfolios"), list) else []
    return JSONResponse(evaluate_servicecatalog_portfolios(portfolios))


@router.get("/network/aws-servicecatalog-share/report.md")
async def ui_aws_servicecatalog_share_markdown() -> PlainTextResponse:
    sample = evaluate_servicecatalog_portfolios([{"DisplayName": "pf-private", "AccountShares": [], "OrgShares": []}])
    lines = ["# AWS Service Catalog Portfolio Share Audit (sandbox)", "", "| Portfolio | Account Shares | Org Shares | Risk |", "| --- | ---: | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['portfolio_name']} | {r['account_share_count']} | {r['org_share_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
