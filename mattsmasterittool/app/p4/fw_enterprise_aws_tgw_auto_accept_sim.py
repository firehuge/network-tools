"""FWV249C: AWS EC2 Transit Gateway Auto-Accept & Default-Route-Table Auditor (sandbox-verified).

Audits AWS EC2 Transit Gateways for ``AutoAcceptSharedAttachments == "enable"``
and ``DefaultRouteTableAssociation == "enable"`` which can bypass hub-and-spoke
firewall inspection VPC segmentation.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("tgws_audited", "Total Transit Gateways inspected", "int"),
    ("auto_accept_tgws", "Transit Gateways auto-accepting shared attachments", "int"),
    ("default_assoc_tgws", "Transit Gateways auto-associating default route tables", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_tgw_posture(
    tgws: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    auto_acc = 0
    def_assoc = 0

    for tgw in tgws:
        tid = str(tgw.get("TransitGatewayId") or "unnamed-tgw")
        opts = tgw.get("Options") if isinstance(tgw.get("Options"), dict) else {}
        if str(opts.get("AutoAcceptSharedAttachments") or "disable").lower() == "enable":
            auto_acc += 1
            findings.append({
                "resource": tid,
                "code": "TGW_AUTO_ACCEPT_SHARED_ATTACHMENTS",
                "severity": "high",
                "detail": f"Transit Gateway {tid} automatically accepts cross-account shared VPC attachments.",
                "remediation": "Set AutoAcceptSharedAttachments=disable and require explicit change-controlled approval.",
            })
        if str(opts.get("DefaultRouteTableAssociation") or "disable").lower() == "enable":
            def_assoc += 1
            findings.append({
                "resource": tid,
                "code": "TGW_DEFAULT_ROUTE_TABLE_ASSOCIATION",
                "severity": "medium",
                "detail": f"Transit Gateway {tid} auto-associates new attachments into the default route table.",
                "remediation": "Disable DefaultRouteTableAssociation and assign segmented spoke/inspection route tables.",
            })

    if auto_acc > 0:
        sev = "high"
    elif def_assoc > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_tgw_auto_accept.v1",
        "verification_tier": verification_tier,
        "region": region,
        "tgws_audited": len(tgws),
        "auto_accept_tgws": auto_acc,
        "default_assoc_tgws": def_assoc,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_tgw_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    tgws = ec2_client.describe_transit_gateways().get("TransitGateways", [])
    return audit_tgw_posture(tgws, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Transit Gateway Auto-Accept Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **TGWs Audited:** {report['tgws_audited']} | **Auto-Accept:** {report['auto_accept_tgws']} | **Default Route Assoc:** {report['default_assoc_tgws']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Transit Gateway segmentation posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-tgw-auto-accept/audit")
async def api_audit_tgw(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tgws = payload.get("transit_gateways") if isinstance(payload.get("transit_gateways"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_tgw_posture(tgws, region=region))


@router.post("/network/aws-tgw-auto-accept/audit.md")
async def ui_audit_tgw_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tgws = payload.get("transit_gateways") if isinstance(payload.get("transit_gateways"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_tgw_posture(tgws, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
