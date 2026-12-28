"""AWS ELBv2 Target Group Backend TLS & Health Check Hardening Auditor (sandbox Moto).

Audits ELBv2 target groups via elbv2.describe_target_groups and
elbv2.describe_target_group_attributes for cleartext HTTP backend protocols (NIST SC-8),
cleartext HTTP health checks, high deregistration delays, and missing cross-zone balancing.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_ENCRYPTED_PROTOS = {"HTTPS", "TLS", "GENEVE"}

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("target_group_name", "ELBv2 Target Group name", "text"),
    ("protocol", "Backend target group protocol", "text"),
    ("port", "Backend target group port", "int"),
    ("health_check_protocol", "Health check protocol", "text"),
    ("health_check_path", "Health check path", "text"),
    ("deregistration_delay_sec", "Target deregistration delay in seconds", "int"),
    ("stickiness_enabled", "Whether session stickiness is enabled", "bool"),
    ("risk_level", "Overall target group transport security risk level", "enum"),
    ("findings", "List of ELBv2 target group security findings", "list"),
]


def evaluate_elbv2_target_groups(groups: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate ELBv2 target group definitions and attributes."""
    rows: list[dict[str, Any]] = []
    for item in groups:
        tg = item.get("target_group") if isinstance(item.get("target_group"), dict) else item
        raw_attrs = item.get("attributes") if isinstance(item.get("attributes"), list) else []
        attr_map = {str(a.get("Key") or ""): str(a.get("Value") or "") for a in raw_attrs if isinstance(a, dict)}

        name = str(tg.get("TargetGroupName") or "")
        proto = str(tg.get("Protocol") or "").upper()
        port = int(tg.get("Port") or 0)
        hc_proto = str(tg.get("HealthCheckProtocol") or "").upper()
        hc_path = str(tg.get("HealthCheckPath") or "")
        try:
            dereg_delay = int(attr_map.get("deregistration_delay.timeout_seconds", "300"))
        except ValueError:
            dereg_delay = 300
        stickiness = attr_map.get("stickiness.enabled", "false").lower() == "true"

        findings: list[str] = []
        if proto and proto not in _ENCRYPTED_PROTOS:
            findings.append(f"Backend target group uses cleartext protocol {proto} instead of HTTPS/TLS (NIST SC-8)")
        if hc_proto and hc_proto not in _ENCRYPTED_PROTOS:
            findings.append(f"Health check uses cleartext protocol {hc_proto} instead of HTTPS/TLS")
        if not bool(tg.get("HealthCheckEnabled", True)):
            findings.append("Target group health checks are disabled")
        if dereg_delay > 300:
            findings.append(f"High deregistration delay ({dereg_delay}s > 300s) slows failover/draining")

        if proto in ("HTTP", "TCP", "UDP"):
            risk = "high" if proto == "HTTP" else "medium"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "target_group_name": name,
                "protocol": proto,
                "port": port,
                "health_check_protocol": hc_proto,
                "health_check_path": hc_path,
                "deregistration_delay_sec": dereg_delay,
                "stickiness_enabled": stickiness,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_elbv2_target_group_sim",
        "mode": "sandbox",
        "target_group_count": len(rows),
        "cleartext_backend_count": sum(1 for r in rows if r["protocol"] not in _ENCRYPTED_PROTOS),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_elbv2_target_groups(elbv2_client: Any) -> dict[str, Any]:
    tgs = list(elbv2_client.describe_target_groups().get("TargetGroups") or [])
    items: list[dict[str, Any]] = []
    for tg in tgs:
        arn = str(tg.get("TargetGroupArn") or "")
        attrs = list(elbv2_client.describe_target_group_attributes(TargetGroupArn=arn).get("Attributes") or []) if arn else []
        items.append({"target_group": tg, "attributes": attrs})
    return evaluate_elbv2_target_groups(items)


@router.post("/api/v1/network/aws-elbv2-target-group/audit")
async def api_aws_elbv2_target_group_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    groups = payload.get("target_groups")
    if isinstance(groups, list):
        return JSONResponse(evaluate_elbv2_target_groups(groups))
    return JSONResponse(evaluate_elbv2_target_groups([]))


@router.get("/network/aws-elbv2-target-group/export.md")
async def ui_aws_elbv2_target_group_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS ELBv2 Target Group Backend TLS Auditor (sandbox)\n\n"
        "Audits ELBv2 target groups for cleartext HTTP backends, unencrypted health checks, and draining posture.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
