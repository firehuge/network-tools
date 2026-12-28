"""FWV255B: Moto Sandbox AWS EC2 Launch Template IMDSv2 & Public-IP Posture Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_templates", "Total EC2 Launch Templates inspected", "int"),
    ("imdsv1_allowed_templates", "Templates not enforcing MetadataOptions.HttpTokens=required", "int"),
    ("hop_limit_gt1_templates", "Templates allowing IMDS HttpPutResponseHopLimit > 1", "int"),
    ("public_ip_nic_templates", "Templates setting AssociatePublicIpAddress=True on NICs", "int"),
    ("posture_score", "EC2 Launch Template posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable EC2 Launch Template findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_launch_tpl_imdsv2(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_versions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    versions: list[dict[str, Any]] = []
    if sample_versions is not None:
        versions = sample_versions
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        tpls = ec2_client.describe_launch_templates().get("LaunchTemplates", [])
        for tpl in tpls:
            tid = tpl.get("LaunchTemplateId", "")
            if tid:
                vers = ec2_client.describe_launch_template_versions(LaunchTemplateId=tid).get("LaunchTemplateVersions", [])
                if vers:
                    versions.append(vers[-1])

    imdsv1 = 0
    hop_gt1 = 0
    pub_nic = 0
    findings: list[str] = []

    for ver in versions:
        tname = str(ver.get("LaunchTemplateName") or ver.get("LaunchTemplateId") or "unknown")
        data = ver.get("LaunchTemplateData", {}) or {}
        meta = data.get("MetadataOptions", {}) or {}
        if str(meta.get("HttpTokens", "")).lower() != "required":
            imdsv1 += 1
            findings.append(f"Launch template '{tname}' does not enforce IMDSv2 (HttpTokens=required); SSRF credential theft risk.")
        try:
            hop = int(meta.get("HttpPutResponseHopLimit", 1))
        except (TypeError, ValueError):
            hop = 1
        if hop > 1:
            hop_gt1 += 1
            findings.append(f"Launch template '{tname}' sets HttpPutResponseHopLimit={hop} (>1); container workloads can reach host IMDS.")
        nics = data.get("NetworkInterfaces", []) or []
        if any(bool(n.get("AssociatePublicIpAddress", False)) for n in nics):
            pub_nic += 1
            findings.append(f"Launch template '{tname}' enables AssociatePublicIpAddress=True on a network interface.")

    score = max(0, 100 - (imdsv1 * 30) - (pub_nic * 25) - (hop_gt1 * 15))
    severity = "HIGH" if (imdsv1 > 0 or pub_nic > 0) else ("MEDIUM" if hop_gt1 > 0 else "PASS")
    return {
        "region": region,
        "total_templates": len(versions),
        "imdsv1_allowed_templates": imdsv1,
        "hop_limit_gt1_templates": hop_gt1,
        "public_ip_nic_templates": pub_nic,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Launch Template IMDSv2 & Public-IP Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Templates:** `{res['total_templates']}` | **IMDSv1 Allowed:** `{res['imdsv1_allowed_templates']}` | **Hop>1:** `{res['hop_limit_gt1_templates']}` | **Public NIC:** `{res['public_ip_nic_templates']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All Launch Templates enforce IMDSv2 with hop limit 1 and private NICs."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-launch-tpl-imdsv2-sim/audit")
async def api_audit_launch_tpl(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_launch_tpl_imdsv2(
        region=str(payload.get("region", "us-east-1")),
        sample_versions=payload.get("sample_versions") if isinstance(payload.get("sample_versions"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-launch-tpl-imdsv2-sim/audit.md")
async def ui_audit_launch_tpl_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_launch_tpl_imdsv2(region=region, sample_versions=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
