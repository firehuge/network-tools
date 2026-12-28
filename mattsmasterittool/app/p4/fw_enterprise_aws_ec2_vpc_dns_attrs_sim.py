"""FWV256C: Moto Sandbox AWS EC2 VPC DNS Support & PrivateLink Hostnames Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_vpcs", "Total EC2 VPCs inspected", "int"),
    ("dns_support_disabled_vpcs", "VPCs with enableDnsSupport disabled", "int"),
    ("dns_hostnames_disabled_vpcs", "VPCs with enableDnsHostnames disabled", "int"),
    ("affected_vpc_ids", "VPC IDs missing PrivateLink/Resolver DNS attributes", "list"),
    ("posture_score", "VPC DNS attribute posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable VPC DNS attribute findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_vpc_dns_attrs(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_vpcs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    vpcs: list[dict[str, Any]] = []
    if sample_vpcs is not None:
        vpcs = sample_vpcs
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        for v in ec2_client.describe_vpcs().get("Vpcs", []):
            vid = v.get("VpcId", "")
            sup = bool(ec2_client.describe_vpc_attribute(VpcId=vid, Attribute="enableDnsSupport").get("EnableDnsSupport", {}).get("Value", False))
            host = bool(ec2_client.describe_vpc_attribute(VpcId=vid, Attribute="enableDnsHostnames").get("EnableDnsHostnames", {}).get("Value", False))
            vpcs.append({"VpcId": vid, "EnableDnsSupport": sup, "EnableDnsHostnames": host})

    no_sup = 0
    no_host = 0
    affected: list[str] = []
    findings: list[str] = []

    for v in vpcs:
        vid = str(v.get("VpcId", "unknown"))
        if not bool(v.get("EnableDnsSupport", False)):
            no_sup += 1
            affected.append(vid)
            findings.append(f"VPC {vid} has enableDnsSupport=False; Amazon Route 53 Resolver and PrivateLink DNS are broken.")
        if not bool(v.get("EnableDnsHostnames", False)):
            no_host += 1
            if vid not in affected:
                affected.append(vid)
            findings.append(f"VPC {vid} has enableDnsHostnames=False; PrivateLink private DNS names cannot be enabled for interface endpoints.")

    score = max(0, 100 - (no_sup * 30) - (no_host * 15))
    severity = "HIGH" if no_sup > 0 else ("MEDIUM" if no_host > 0 else "PASS")
    return {
        "region": region,
        "total_vpcs": len(vpcs),
        "dns_support_disabled_vpcs": no_sup,
        "dns_hostnames_disabled_vpcs": no_host,
        "affected_vpc_ids": affected,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 VPC DNS Support & PrivateLink Hostnames Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **VPCs:** `{res['total_vpcs']}` | **No DNS Support:** `{res['dns_support_disabled_vpcs']}` | **No DNS Hostnames:** `{res['dns_hostnames_disabled_vpcs']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All VPCs enable Route 53 Resolver DNS support and PrivateLink DNS hostnames."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-vpc-dns-attrs-sim/audit")
async def api_audit_vpc_dns(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_vpc_dns_attrs(
        region=str(payload.get("region", "us-east-1")),
        sample_vpcs=payload.get("sample_vpcs") if isinstance(payload.get("sample_vpcs"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-vpc-dns-attrs-sim/audit.md")
async def ui_audit_vpc_dns_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_vpc_dns_attrs(region=region, sample_vpcs=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
