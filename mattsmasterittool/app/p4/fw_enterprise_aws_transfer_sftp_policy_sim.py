"""AWS Transfer Family Protocol, Endpoint & TLS Security Policy Auditor (sandbox Moto).

Audits AWS Transfer Family servers via transfer.list_servers and describe_server
for cleartext FTP protocol, PUBLIC internet endpoints, and legacy security policies.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("server_id", "AWS Transfer Family server ID", "text"),
    ("endpoint_type", "Server endpoint type (VPC or PUBLIC)", "text"),
    ("protocols", "Enabled file transfer protocols", "list"),
    ("security_policy", "Configured TransferSecurityPolicy name", "text"),
    ("risk_level", "Overall Transfer Family server risk level", "enum"),
    ("findings", "List of Transfer Family protocol and policy findings", "list"),
]


def evaluate_transfer_servers(servers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in servers:
        sid = str(item.get("ServerId") or item.get("server_id") or "")
        ep = str(item.get("EndpointType") or "PUBLIC").upper()
        protos = [str(p).upper() for p in (item.get("Protocols") if isinstance(item.get("Protocols"), list) else [])]
        pol = str(item.get("SecurityPolicyName") or "TransferSecurityPolicy-2018-11")

        findings: list[str] = []
        has_ftp = "FTP" in protos
        if has_ftp:
            findings.append(f"Transfer server '{sid}' enables cleartext FTP protocol (use SFTP or FTPS only)")
        if ep == "PUBLIC":
            findings.append(f"Transfer server '{sid}' uses PUBLIC endpoint instead of VPC-private endpoint")
        if "2018" in pol or "2019" in pol:
            findings.append(f"Transfer server '{sid}' uses legacy security policy '{pol}' (upgrade to 2024+ FIPS/TLS1.2+ policy)")

        if has_ftp:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "server_id": sid,
            "endpoint_type": ep,
            "protocols": protos,
            "security_policy": pol,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_transfer_sftp_policy_sim",
        "mode": "sandbox",
        "server_count": len(rows),
        "cleartext_ftp_count": sum(1 for r in rows if "FTP" in r["protocols"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_transfer_servers(transfer_client: Any) -> dict[str, Any]:
    summaries = transfer_client.list_servers().get("Servers", [])
    detailed = [
        transfer_client.describe_server(ServerId=s["ServerId"]).get("Server", s)
        for s in summaries
        if s.get("ServerId")
    ]
    return evaluate_transfer_servers(detailed)


@router.post("/api/v1/network/aws-transfer-sftp-policy/audit")
async def api_aws_transfer_sftp_policy_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    servers = payload.get("servers") if isinstance(payload, dict) and isinstance(payload.get("servers"), list) else []
    return JSONResponse(evaluate_transfer_servers(servers))


@router.get("/network/aws-transfer-sftp-policy/report.md")
async def ui_aws_transfer_sftp_policy_markdown() -> PlainTextResponse:
    sample = evaluate_transfer_servers([
        {"ServerId": "s-01234567", "EndpointType": "VPC", "Protocols": ["SFTP"], "SecurityPolicyName": "TransferSecurityPolicy-2024-01"}
    ])
    lines = ["# AWS Transfer Family SFTP Policy Audit (sandbox)", "", "| Server ID | Endpoint | Protocols | Policy | Risk |", "| --- | --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['server_id']} | {r['endpoint_type']} | {','.join(r['protocols'])} | {r['security_policy']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
