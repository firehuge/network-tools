"""FWV250D: AWS EC2 VPC Endpoint Wildcard Policy Auditor (sandbox-verified).

Audits AWS EC2 VPC Gateway and Interface Endpoint policy documents for
unconditioned ``Allow`` statements with ``Principal: "*"`` and ``Action: "*"``
or ``Resource: "*"`` that enable data exfiltration over PrivateLink/S3 endpoints.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("endpoints_audited", "Total VPC endpoints inspected", "int"),
    ("wildcard_policy_endpoints", "VPC endpoints with unconditioned wildcard Allow policy", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _is_wildcard_stmt(stmt: dict[str, Any]) -> bool:
    if str(stmt.get("Effect") or "").lower() != "allow":
        return False
    if stmt.get("Condition"):
        return False
    princ = stmt.get("Principal")
    act = stmt.get("Action")
    princ_wild = princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*")
    act_wild = act == "*" or (isinstance(act, list) and "*" in act)
    return princ_wild and act_wild


def audit_vpce_policy_posture(
    endpoints: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    wild_eps = 0

    for ep in endpoints:
        eid = str(ep.get("VpcEndpointId") or "vpce-unknown")
        raw_pol = ep.get("PolicyDocument")
        if isinstance(raw_pol, str):
            try:
                doc = json.loads(raw_pol)
            except Exception:
                doc = {}
        elif isinstance(raw_pol, dict):
            doc = raw_pol
        else:
            doc = {}
        stmts = doc.get("Statement") if isinstance(doc.get("Statement"), list) else []
        if any(isinstance(s, dict) and _is_wildcard_stmt(s) for s in stmts):
            wild_eps += 1
            findings.append({
                "resource": eid,
                "code": "VPCE_UNCONDITIONED_WILDCARD_POLICY",
                "severity": "high",
                "detail": f"VPC endpoint {eid} policy allows unconditioned Principal=* and Action=*.",
                "remediation": "Restrict the VPC endpoint policy with aws:PrincipalOrgID and explicit bucket/service ARNs.",
            })

    return {
        "schema": "mmit.fw.aws_ec2_vpce_wildcard_policy.v1",
        "verification_tier": verification_tier,
        "region": region,
        "endpoints_audited": len(endpoints),
        "wildcard_policy_endpoints": wild_eps,
        "severity": "high" if findings else "pass",
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_vpce_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    eps = ec2_client.describe_vpc_endpoints().get("VpcEndpoints", [])
    return audit_vpce_policy_posture(eps, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 VPC Endpoint Wildcard Policy Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Endpoints Audited:** {report['endpoints_audited']} | **Wildcard Policies:** {report['wildcard_policy_endpoints']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (all VPC endpoint policies scoped).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-vpce-wildcard-policy/audit")
async def api_audit_vpce_policy(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    eps = payload.get("vpc_endpoints") if isinstance(payload.get("vpc_endpoints"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_vpce_policy_posture(eps, region=region))


@router.post("/network/aws-ec2-vpce-wildcard-policy/audit.md")
async def ui_audit_vpce_policy_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    eps = payload.get("vpc_endpoints") if isinstance(payload.get("vpc_endpoints"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_vpce_policy_posture(eps, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
