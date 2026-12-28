"""FWV246C: AWS EventBridge Bus Wildcard-Principal Policy Auditor (sandbox-verified).

Audits AWS EventBridge event bus resource policies for ``Effect: Allow`` with
wildcard ``Principal: "*"`` lacking an ``aws:PrincipalOrgID`` or ``aws:SourceAccount``
condition.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("buses_audited", "Total EventBridge buses inspected", "int"),
    ("open_policy_buses", "EventBridge buses with unconditioned wildcard Allow policies", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _is_wildcard_principal(principal: Any) -> bool:
    def _wild(val: Any) -> bool:
        return isinstance(val, str) and (val.strip() == "*" or ":*:root" in val.strip())

    if _wild(principal):
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if _wild(aws) or (isinstance(aws, list) and any(_wild(x) for x in aws)):
            return True
    return False


def audit_eventbridge_buses_posture(
    buses: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    open_buses = 0

    for bus in buses:
        bname = str(bus.get("Name") or "unnamed-bus")
        raw_pol = bus.get("Policy")
        pol = json.loads(raw_pol) if isinstance(raw_pol, str) and raw_pol.strip() else (raw_pol if isinstance(raw_pol, dict) else {})
        stmts = pol.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts:
            if not isinstance(st, dict):
                continue
            if str(st.get("Effect") or "").lower() == "allow" and _is_wildcard_principal(st.get("Principal")) and not st.get("Condition"):
                open_buses += 1
                findings.append({
                    "resource": bname,
                    "code": "EVENTBRIDGE_WILDCARD_PRINCIPAL_POLICY",
                    "severity": "critical",
                    "detail": f"EventBridge bus {bname} allows Principal=* without any Condition restriction.",
                    "remediation": "Restrict EventBridge bus resource policies to explicit accounts or aws:PrincipalOrgID.",
                })
                break

    sev = "critical" if open_buses > 0 else "pass"
    return {
        "schema": "mmit.fw.aws_eventbridge_bus_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "buses_audited": len(buses),
        "open_policy_buses": open_buses,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_eventbridge_from_boto3(ev_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in ev_client.list_event_buses().get("EventBuses", []):
        rows.append(ev_client.describe_event_bus(Name=item["Name"]))
    return audit_eventbridge_buses_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EventBridge Bus Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Buses Audited:** {report['buses_audited']} | **Open Policy Buses:** {report['open_policy_buses']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean EventBridge bus policy posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-eventbridge-bus-perimeter/audit")
async def api_audit_eventbridge_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    buses = payload.get("buses") if isinstance(payload.get("buses"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_eventbridge_buses_posture(buses, region=region))


@router.post("/network/aws-eventbridge-bus-perimeter/audit.md")
async def ui_audit_eventbridge_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    buses = payload.get("buses") if isinstance(payload.get("buses"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_eventbridge_buses_posture(buses, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
