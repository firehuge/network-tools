"""AWS SWF Domain Execution History Retention Auditor (sandbox Moto).

Audits Simple Workflow Service domains via swf.list_domains and
swf.describe_domain for domains whose workflow execution history retention is
NONE or shorter than a minimum number of days.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

MIN_RETENTION_DAYS = 30

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain_name", "SWF domain name", "text"),
    ("retention_days", "Workflow execution history retention in days (0 when NONE)", "int"),
    ("retention_sufficient", "Whether retention meets the minimum number of days", "bool"),
    ("risk_level", "Overall SWF history retention risk level", "enum"),
    ("findings", "List of SWF history retention findings", "list"),
]


def evaluate_swf_domains(domains: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for d in domains:
        if not isinstance(d, dict):
            continue
        name = str(d.get("name") or d.get("domain_name") or "")
        cfg = d.get("configuration") if isinstance(d.get("configuration"), dict) else d
        raw = str(cfg.get("workflowExecutionRetentionPeriodInDays") or "").strip().upper()
        none_retention = raw in ("", "NONE")
        try:
            days = 0 if none_retention else int(raw)
        except ValueError:
            days = 0
        ok = days >= MIN_RETENTION_DAYS

        findings: list[str] = []
        if none_retention:
            findings.append(f"SWF domain '{name}' does not retain workflow execution history (NONE)")
        elif not ok:
            findings.append(f"SWF domain '{name}' retains workflow execution history for only {days} day(s), below {MIN_RETENTION_DAYS}")

        if none_retention:
            risk = "high"
        elif not ok:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "domain_name": name,
            "retention_days": days,
            "retention_sufficient": ok,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_swf_retention_sim",
        "mode": "sandbox",
        "domain_count": len(rows),
        "short_retention_count": sum(1 for r in rows if not r["retention_sufficient"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_swf_domains(swf_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for status in ("REGISTERED", "DEPRECATED"):
        token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"registrationStatus": status}
            if token:
                kwargs["nextPageToken"] = token
            page = swf_client.list_domains(**kwargs)
            for d in page.get("domainInfos", []):
                name = d.get("name")
                cfg: dict[str, Any] = {}
                if name:
                    cfg = swf_client.describe_domain(name=name).get("configuration", {})
                detailed.append({**d, "configuration": cfg})
            token = page.get("nextPageToken")
            if not token:
                break
    return evaluate_swf_domains(detailed)


@router.post("/api/v1/network/aws-swf-retention/audit")
async def api_aws_swf_retention_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domains = payload.get("domains") if isinstance(payload, dict) and isinstance(payload.get("domains"), list) else []
    return JSONResponse(evaluate_swf_domains(domains))


@router.get("/network/aws-swf-retention/report.md")
async def ui_aws_swf_retention_markdown() -> PlainTextResponse:
    sample = evaluate_swf_domains([{"name": "dom-ok", "configuration": {"workflowExecutionRetentionPeriodInDays": "90"}}])
    lines = ["# AWS SWF Retention Audit (sandbox)", "", "| Domain | Retention Days | Sufficient | Risk |", "| --- | ---: | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['domain_name']} | {r['retention_days']} | {r['retention_sufficient']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
