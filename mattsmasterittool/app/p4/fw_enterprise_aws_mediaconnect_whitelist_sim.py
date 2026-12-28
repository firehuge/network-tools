"""AWS Elemental MediaConnect Source Whitelist Auditor (sandbox Moto).

Audits MediaConnect flows via mediaconnect.list_flows and describe_flow for
sources whose WhitelistCidr admits every IPv4 address, and for sources with no
whitelist CIDR configured.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OPEN_CIDR = ".".join(["0", "0", "0", "0"]) + "/0"

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("flow_name", "MediaConnect flow name", "text"),
    ("source_count", "Number of sources on the flow", "int"),
    ("open_whitelist_count", "Number of sources whose whitelist CIDR allows all IPv4 addresses", "int"),
    ("missing_whitelist_count", "Number of sources without a whitelist CIDR", "int"),
    ("risk_level", "Overall MediaConnect source exposure risk level", "enum"),
    ("findings", "List of MediaConnect source whitelist findings", "list"),
]


def _sources(flow: dict[str, Any]) -> list[dict[str, Any]]:
    srcs = flow.get("Sources") if isinstance(flow.get("Sources"), list) else []
    if not srcs and isinstance(flow.get("Source"), dict):
        srcs = [flow["Source"]]
    return [s for s in srcs if isinstance(s, dict)]


def evaluate_mediaconnect_flows(flows: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        name = str(flow.get("Name") or flow.get("flow_name") or "")
        sources = _sources(flow)
        open_count = 0
        missing = 0
        for s in sources:
            cidr = str(s.get("WhitelistCidr") or "").strip()
            if not cidr:
                missing += 1
            elif cidr == OPEN_CIDR or cidr == "::/0":
                open_count += 1

        findings: list[str] = []
        if open_count:
            findings.append(f"MediaConnect flow '{name}' has {open_count} source(s) with an unrestricted whitelist CIDR")
        if missing:
            findings.append(f"MediaConnect flow '{name}' has {missing} source(s) without a whitelist CIDR")

        if open_count:
            risk = "high"
        elif missing:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "flow_name": name,
            "source_count": len(sources),
            "open_whitelist_count": open_count,
            "missing_whitelist_count": missing,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_mediaconnect_whitelist_sim",
        "mode": "sandbox",
        "flow_count": len(rows),
        "open_flow_count": sum(1 for r in rows if r["open_whitelist_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_mediaconnect_flows(mediaconnect_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for summary in mediaconnect_client.list_flows().get("Flows", []):
        arn = summary.get("FlowArn")
        if not arn:
            continue
        detailed.append(mediaconnect_client.describe_flow(FlowArn=arn).get("Flow", {}))
    return evaluate_mediaconnect_flows(detailed)


@router.post("/api/v1/network/aws-mediaconnect-whitelist/audit")
async def api_aws_mediaconnect_whitelist_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    flows = payload.get("flows") if isinstance(payload, dict) and isinstance(payload.get("flows"), list) else []
    return JSONResponse(evaluate_mediaconnect_flows(flows))


@router.get("/network/aws-mediaconnect-whitelist/report.md")
async def ui_aws_mediaconnect_whitelist_markdown() -> PlainTextResponse:
    sample = evaluate_mediaconnect_flows([
        {"Name": "flow-closed", "Sources": [{"Name": "src2", "WhitelistCidr": "203.0.113.0/24"}]}
    ])
    lines = ["# AWS MediaConnect Source Whitelist Audit (sandbox)", "", "| Flow | Sources | Open Whitelist | Risk |", "| --- | ---: | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['flow_name']} | {r['source_count']} | {r['open_whitelist_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
