"""AWS IVS Channel Playback Authorization & Insecure Ingest Auditor (sandbox Moto).

Audits Amazon IVS channels via ivs.list_channels and ivs.get_channel for
channels that do not require playback authorization and channels that allow
insecure (non-RTMPS) ingest.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("channel_name", "IVS channel name", "text"),
    ("playback_authorized", "Whether the channel requires playback authorization", "bool"),
    ("insecure_ingest", "Whether the channel allows insecure ingest", "bool"),
    ("risk_level", "Overall IVS channel security risk level", "enum"),
    ("findings", "List of IVS channel authorization and ingest findings", "list"),
]


def evaluate_ivs_channels(channels: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for ch in channels:
        if not isinstance(ch, dict):
            continue
        name = str(ch.get("name") or ch.get("channel_name") or "")
        authorized = bool(ch.get("authorized", False))
        insecure = bool(ch.get("insecureIngest", False))

        findings: list[str] = []
        if not authorized:
            findings.append(f"IVS channel '{name}' does not require playback authorization")
        if insecure:
            findings.append(f"IVS channel '{name}' allows insecure ingest instead of RTMPS")

        if not authorized and insecure:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "channel_name": name,
            "playback_authorized": authorized,
            "insecure_ingest": insecure,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_ivs_channel_auth_sim",
        "mode": "sandbox",
        "channel_count": len(rows),
        "unauthorized_count": sum(1 for r in rows if not r["playback_authorized"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_ivs_channels(ivs_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for summary in ivs_client.list_channels().get("channels", []):
        arn = summary.get("arn")
        if not arn:
            continue
        detailed.append(ivs_client.get_channel(arn=arn).get("channel", {}))
    return evaluate_ivs_channels(detailed)


@router.post("/api/v1/network/aws-ivs-channel-auth/audit")
async def api_aws_ivs_channel_auth_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    channels = payload.get("channels") if isinstance(payload, dict) and isinstance(payload.get("channels"), list) else []
    return JSONResponse(evaluate_ivs_channels(channels))


@router.get("/network/aws-ivs-channel-auth/report.md")
async def ui_aws_ivs_channel_auth_markdown() -> PlainTextResponse:
    sample = evaluate_ivs_channels([{"name": "locked", "authorized": True, "insecureIngest": False}])
    lines = ["# AWS IVS Channel Authorization Audit (sandbox)", "", "| Channel | Authorized | Insecure Ingest | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['channel_name']} | {r['playback_authorized']} | {r['insecure_ingest']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
