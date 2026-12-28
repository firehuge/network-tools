"""FWV248C: AWS Security Hub Controls & Consolidated-Findings Auditor (sandbox-verified).

Audits AWS Security Hub regional hub configuration for enabled hub,
``AutoEnableControls=True``, and consolidated ``SECURITY_CONTROL`` finding
generation.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("hub_enabled", "Whether Security Hub is enabled in the region", "bool"),
    ("auto_enable_controls", "Whether new security controls auto-enable", "bool"),
    ("consolidated_controls", "Whether ControlFindingGenerator is SECURITY_CONTROL", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_securityhub_posture(
    hub: dict[str, Any] | None,
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    enabled = bool(hub and str(hub.get("HubArn") or "").strip())
    auto_ctrl = bool(hub.get("AutoEnableControls")) if hub else False
    consolidated = str((hub or {}).get("ControlFindingGenerator") or "").upper() == "SECURITY_CONTROL"

    if not enabled:
        findings.append({
            "resource": region,
            "code": "SECURITYHUB_DISABLED",
            "severity": "high",
            "detail": f"AWS Security Hub is not enabled in {region}.",
            "remediation": "Enable AWS Security Hub with CIS and AWS Foundational Security Best Practices standards.",
        })
    else:
        if not auto_ctrl:
            findings.append({
                "resource": str(hub.get("HubArn")),
                "code": "SECURITYHUB_AUTO_ENABLE_CONTROLS_OFF",
                "severity": "medium",
                "detail": "Security Hub AutoEnableControls is disabled.",
                "remediation": "Enable AutoEnableControls=True so newly released security checks activate automatically.",
            })
        if not consolidated:
            findings.append({
                "resource": str(hub.get("HubArn")),
                "code": "SECURITYHUB_LEGACY_STANDARD_FINDINGS",
                "severity": "low",
                "detail": "Security Hub is not using consolidated SECURITY_CONTROL finding generation.",
                "remediation": "Switch ControlFindingGenerator to SECURITY_CONTROL to deduplicate cross-standard alerts.",
            })

    if not enabled:
        sev = "high"
    elif not auto_ctrl:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_securityhub_posture.v1",
        "verification_tier": verification_tier,
        "region": region,
        "hub_enabled": enabled,
        "auto_enable_controls": auto_ctrl,
        "consolidated_controls": consolidated,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_securityhub_from_boto3(sh_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    try:
        hub = sh_client.describe_hub()
    except Exception:
        hub = None
    return audit_securityhub_posture(hub, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Security Hub Posture Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Hub Enabled:** {report['hub_enabled']} | **Auto-Enable Controls:** {report['auto_enable_controls']} | **Consolidated Controls:** {report['consolidated_controls']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Security Hub posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-securityhub-posture/audit")
async def api_audit_securityhub(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    hub = payload.get("hub") if isinstance(payload.get("hub"), dict) else None
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_securityhub_posture(hub, region=region))


@router.post("/network/aws-securityhub-posture/audit.md")
async def ui_audit_securityhub_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    hub = payload.get("hub") if isinstance(payload.get("hub"), dict) else None
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_securityhub_posture(hub, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
