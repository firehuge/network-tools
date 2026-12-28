"""FWV253D: Moto Sandbox AWS EC2 Subnet Auto-Assign Public IPv4/IPv6 Exposure Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_subnets", "Total EC2 subnets inspected", "int"),
    ("auto_public_ipv4_subnets", "Subnets with MapPublicIpOnLaunch enabled", "int"),
    ("auto_public_ipv6_subnets", "Subnets with AssignIpv6AddressOnCreation enabled", "int"),
    ("exposed_subnet_ids", "Subnet IDs auto-assigning public addresses", "list"),
    ("posture_score", "Subnet public-IP exposure posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable subnet public-IP exposure findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_subnet_auto_public_ip(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_subnets: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_subnets is not None:
        subnets = sample_subnets
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        subnets = ec2_client.describe_subnets().get("Subnets", [])

    pub_v4 = 0
    pub_v6 = 0
    exposed: list[str] = []
    findings: list[str] = []

    for sub in subnets:
        sid = str(sub.get("SubnetId", "unknown"))
        v4 = bool(sub.get("MapPublicIpOnLaunch", False))
        v6 = bool(sub.get("AssignIpv6AddressOnCreation", False))
        if v4:
            pub_v4 += 1
            exposed.append(sid)
            findings.append(f"Subnet {sid} has MapPublicIpOnLaunch=True; instances launched here auto-receive public IPv4 (NIST SC-7).")
        if v6:
            pub_v6 += 1
            if sid not in exposed:
                exposed.append(sid)
            findings.append(f"Subnet {sid} has AssignIpv6AddressOnCreation=True; verify IPv6 egress-only/firewall segmentation.")

    score = max(0, 100 - (pub_v4 * 25) - (pub_v6 * 15))
    severity = "HIGH" if pub_v4 > 0 else ("MEDIUM" if pub_v6 > 0 else "PASS")
    return {
        "region": region,
        "total_subnets": len(subnets),
        "auto_public_ipv4_subnets": pub_v4,
        "auto_public_ipv6_subnets": pub_v6,
        "exposed_subnet_ids": exposed,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Subnet Auto-Assign Public IP Exposure Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Total Subnets:** `{res['total_subnets']}` | **Auto Public IPv4:** `{res['auto_public_ipv4_subnets']}` | **Auto Public IPv6:** `{res['auto_public_ipv6_subnets']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["No subnets auto-assign public IPv4 or IPv6 addresses."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-subnet-auto-public-ip-sim/audit")
async def api_audit_subnets(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_subnet_auto_public_ip(
        region=str(payload.get("region", "us-east-1")),
        sample_subnets=payload.get("sample_subnets") if isinstance(payload.get("sample_subnets"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-subnet-auto-public-ip-sim/audit.md")
async def ui_audit_subnets_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_subnet_auto_public_ip(region=region, sample_subnets=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
