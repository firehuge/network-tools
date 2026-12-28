"""FWV246D: AWS Auto Scaling Launch-Config Public-IP & IMDSv2 Auditor (sandbox-verified).

Audits AWS Auto Scaling Launch Configurations for ``AssociatePublicIpAddress == True``
and missing IMDSv2 enforcement (``MetadataOptions.HttpTokens != "required"``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("launch_configs_audited", "Total Auto Scaling launch configurations inspected", "int"),
    ("public_ip_configs", "Launch configs assigning public IPv4 addresses", "int"),
    ("imdsv1_allowed_configs", "Launch configs not enforcing IMDSv2 HttpTokens=required", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_asg_launch_configs_posture(
    launch_configs: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    pub_ip = 0
    imdsv1 = 0

    for lc in launch_configs:
        lname = str(lc.get("LaunchConfigurationName") or "unnamed-lc")
        if bool(lc.get("AssociatePublicIpAddress")):
            pub_ip += 1
            findings.append({
                "resource": lname,
                "code": "ASG_LC_PUBLIC_IP_ENABLED",
                "severity": "high",
                "detail": f"Auto Scaling launch config {lname} associates public IP addresses to instances.",
                "remediation": "Set AssociatePublicIpAddress=False and place Auto Scaling instances behind an ALB/NLB.",
            })
        meta = lc.get("MetadataOptions") if isinstance(lc.get("MetadataOptions"), dict) else {}
        if str(meta.get("HttpTokens") or "optional").lower() != "required":
            imdsv1 += 1
            findings.append({
                "resource": lname,
                "code": "ASG_LC_IMDSV2_NOT_REQUIRED",
                "severity": "high",
                "detail": f"Auto Scaling launch config {lname} does not require IMDSv2 (HttpTokens=required).",
                "remediation": "Migrate to EC2 Launch Templates with MetadataOptions.HttpTokens=required.",
            })

    sev = "high" if (pub_ip > 0 or imdsv1 > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_asg_launch_config_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "launch_configs_audited": len(launch_configs),
        "public_ip_configs": pub_ip,
        "imdsv1_allowed_configs": imdsv1,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_asg_lc_from_boto3(asg_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    lcs = asg_client.describe_launch_configurations().get("LaunchConfigurations", [])
    return audit_asg_launch_configs_posture(lcs, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Auto Scaling Launch-Config Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Launch Configs Audited:** {report['launch_configs_audited']}",
        f"- **Public IP:** {report['public_ip_configs']} | **IMDSv1 Allowed:** {report['imdsv1_allowed_configs']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Auto Scaling launch-config posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-asg-launch-config-perimeter/audit")
async def api_audit_asg_lc_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lcs = payload.get("launch_configs") if isinstance(payload.get("launch_configs"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_asg_launch_configs_posture(lcs, region=region))


@router.post("/network/aws-asg-launch-config-perimeter/audit.md")
async def ui_audit_asg_lc_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lcs = payload.get("launch_configs") if isinstance(payload.get("launch_configs"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_asg_launch_configs_posture(lcs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
