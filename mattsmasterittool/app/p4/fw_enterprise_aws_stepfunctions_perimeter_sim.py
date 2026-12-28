"""FWV242B: AWS Step Functions Logging & X-Ray Tracing Perimeter Auditor (sandbox-verified).

Audits AWS Step Functions state machines for disabled execution logging
(``loggingConfiguration.level == "OFF"``) and disabled X-Ray tracing.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("state_machines_audited", "Total Step Functions state machines inspected", "int"),
    ("logging_disabled", "State machines with execution logging OFF", "int"),
    ("tracing_disabled", "State machines with X-Ray tracing disabled", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_stepfunctions_posture(
    state_machines: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    no_log = 0
    no_trace = 0

    for sm in state_machines:
        name = str(sm.get("name") or "unnamed-sm")
        lcfg = sm.get("loggingConfiguration") if isinstance(sm.get("loggingConfiguration"), dict) else {}
        level = str(lcfg.get("level") or "OFF").upper()
        if level == "OFF":
            no_log += 1
            findings.append({
                "resource": name,
                "code": "SFN_LOGGING_DISABLED",
                "severity": "high",
                "detail": f"Step Functions state machine {name} has execution logging set to OFF.",
                "remediation": "Enable CloudWatch Logs execution logging (ALL or ERROR) on the state machine.",
            })
        tcfg = sm.get("tracingConfiguration") if isinstance(sm.get("tracingConfiguration"), dict) else {}
        if not bool(tcfg.get("enabled")):
            no_trace += 1
            findings.append({
                "resource": name,
                "code": "SFN_XRAY_TRACING_DISABLED",
                "severity": "medium",
                "detail": f"Step Functions state machine {name} has X-Ray tracing disabled.",
                "remediation": "Enable AWS X-Ray active tracing for orchestration audit visibility.",
            })

    if no_log > 0:
        sev = "high"
    elif no_trace > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_stepfunctions_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "state_machines_audited": len(state_machines),
        "logging_disabled": no_log,
        "tracing_disabled": no_trace,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_stepfunctions_from_boto3(sfn_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in sfn_client.list_state_machines().get("stateMachines", []):
        rows.append(sfn_client.describe_state_machine(stateMachineArn=item["stateMachineArn"]))
    return audit_stepfunctions_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Step Functions Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **State Machines Audited:** {report['state_machines_audited']}",
        f"- **Logging Disabled:** {report['logging_disabled']} | **X-Ray Disabled:** {report['tracing_disabled']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Step Functions posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-stepfunctions-perimeter/audit")
async def api_audit_sfn_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    sms = payload.get("state_machines") if isinstance(payload.get("state_machines"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_stepfunctions_posture(sms, region=region))


@router.post("/network/aws-stepfunctions-perimeter/audit.md")
async def ui_audit_sfn_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    sms = payload.get("state_machines") if isinstance(payload.get("state_machines"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_stepfunctions_posture(sms, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
