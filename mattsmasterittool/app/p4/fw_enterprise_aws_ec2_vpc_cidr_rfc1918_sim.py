"""FWV254D: Moto Sandbox AWS EC2 VPC CIDR RFC 1918 & Cross-VPC Overlap Auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_RFC1918_NETS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_vpcs", "Total EC2 VPCs inspected", "int"),
    ("default_vpcs", "Number of default VPCs present", "int"),
    ("non_rfc1918_vpcs", "VPCs using non-RFC-1918 address space", "int"),
    ("overlapping_cidr_pairs", "Count of cross-VPC overlapping CIDR pairs", "int"),
    ("posture_score", "VPC CIDR hygiene posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable VPC CIDR findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def _is_rfc1918(net: ipaddress.IPv4Network) -> bool:
    return any(net.subnet_of(priv) for priv in _RFC1918_NETS)


def audit_aws_ec2_vpc_cidr_rfc1918(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_vpcs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_vpcs is not None:
        vpcs = sample_vpcs
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        vpcs = ec2_client.describe_vpcs().get("Vpcs", [])

    default_cnt = 0
    non_priv = 0
    overlaps = 0
    parsed: list[tuple[str, ipaddress.IPv4Network]] = []
    findings: list[str] = []

    for vpc in vpcs:
        vid = str(vpc.get("VpcId", "unknown"))
        cidr = str(vpc.get("CidrBlock", "")).strip()
        if bool(vpc.get("IsDefault", False)):
            default_cnt += 1
            findings.append(f"Default VPC {vid} ({cidr}) is present; avoid placing production workloads in default VPCs.")
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            continue
        if not _is_rfc1918(net):
            non_priv += 1
            findings.append(f"VPC {vid} uses non-RFC-1918 CIDR {cidr}; verify routable IP allocation.")
        for prev_id, prev_net in parsed:
            if net.overlaps(prev_net):
                overlaps += 1
                findings.append(f"VPC {vid} ({cidr}) overlaps with VPC {prev_id} ({prev_net}), blocking Transit Gateway / VPC Peering routing.")
        parsed.append((vid, net))

    score = max(0, 100 - (overlaps * 30) - (non_priv * 20) - (default_cnt * 10))
    severity = "HIGH" if (overlaps > 0 or non_priv > 0) else ("MEDIUM" if default_cnt > 0 else "PASS")
    return {
        "region": region,
        "total_vpcs": len(vpcs),
        "default_vpcs": default_cnt,
        "non_rfc1918_vpcs": non_priv,
        "overlapping_cidr_pairs": overlaps,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 VPC CIDR RFC 1918 & Overlap Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **VPCs:** `{res['total_vpcs']}` | **Default:** `{res['default_vpcs']}` | **Non-RFC1918:** `{res['non_rfc1918_vpcs']}` | **Overlaps:** `{res['overlapping_cidr_pairs']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All VPC CIDRs are non-overlapping RFC 1918 allocations."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-vpc-cidr-rfc1918-sim/audit")
async def api_audit_vpc_cidr(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_vpc_cidr_rfc1918(
        region=str(payload.get("region", "us-east-1")),
        sample_vpcs=payload.get("sample_vpcs") if isinstance(payload.get("sample_vpcs"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-vpc-cidr-rfc1918-sim/audit.md")
async def ui_audit_vpc_cidr_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_vpc_cidr_rfc1918(region=region, sample_vpcs=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
