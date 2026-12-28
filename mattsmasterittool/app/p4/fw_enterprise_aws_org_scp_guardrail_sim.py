"""FWV249D: AWS Organizations Root SCP Guardrail Auditor (sandbox-verified).

Audits AWS Organizations roots to confirm ``SERVICE_CONTROL_POLICY`` is
``ENABLED`` so preventive multi-account security guardrails can be enforced.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("roots_audited", "Total AWS Organizations roots inspected", "int"),
    ("scp_disabled_roots", "Organization roots without SERVICE_CONTROL_POLICY enabled", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_org_scp_posture(
    roots: list[dict[str, Any]],
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    scp_off = 0

    if not roots:
        findings.append({
            "resource": "organization",
            "code": "AWS_ORG_NO_ROOT",
            "severity": "high",
            "detail": "No AWS Organizations root was found.",
            "remediation": "Enable AWS Organizations with FeatureSet=ALL and activate Service Control Policies.",
        })
    else:
        for root in roots:
            rid = str(root.get("Id") or "r-unknown")
            ptypes = root.get("PolicyTypes") if isinstance(root.get("PolicyTypes"), list) else []
            has_scp = any(
                isinstance(pt, dict)
                and str(pt.get("Type") or "").upper() == "SERVICE_CONTROL_POLICY"
                and str(pt.get("Status") or "").upper() == "ENABLED"
                for pt in ptypes
            )
            if not has_scp:
                scp_off += 1
                findings.append({
                    "resource": rid,
                    "code": "AWS_ORG_SCP_NOT_ENABLED",
                    "severity": "high",
                    "detail": f"AWS Organizations root {rid} does not have SERVICE_CONTROL_POLICY enabled.",
                    "remediation": "Enable SERVICE_CONTROL_POLICY on the Organization root to enforce preventive guardrails.",
                })

    sev = "high" if (not roots or scp_off > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_org_scp_guardrail.v1",
        "verification_tier": verification_tier,
        "roots_audited": len(roots),
        "scp_disabled_roots": scp_off,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_org_from_boto3(org_client: Any) -> dict[str, Any]:
    roots = org_client.list_roots().get("Roots", [])
    return audit_org_scp_posture(roots, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# AWS Organizations SCP Guardrail Audit",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Roots Audited:** {report['roots_audited']} | **SCP Disabled Roots:** {report['scp_disabled_roots']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (SERVICE_CONTROL_POLICY enabled on all roots).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-org-scp-guardrail/audit")
async def api_audit_org_scp(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    roots = payload.get("roots") if isinstance(payload.get("roots"), list) else []
    return JSONResponse(audit_org_scp_posture(roots))


@router.post("/network/aws-org-scp-guardrail/audit.md")
async def ui_audit_org_scp_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    roots = payload.get("roots") if isinstance(payload.get("roots"), list) else []
    return PlainTextResponse(render_markdown(audit_org_scp_posture(roots)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
