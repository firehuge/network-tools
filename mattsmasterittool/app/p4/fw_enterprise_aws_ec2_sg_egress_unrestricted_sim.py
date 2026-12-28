"""FWV255D: Moto Sandbox AWS EC2 Security Group Unrestricted Egress Auditor."""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_ANY_IPV4 = f"{ipaddress.IPv4Address(0)}/0"
_ANY_IPV6 = "::/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_security_groups", "Total EC2 Security Groups inspected", "int"),
    ("unrestricted_ipv4_egress_sgs", "Security Groups allowing all-protocol egress to 0.0.0.0/0", "int"),
    ("unrestricted_ipv6_egress_sgs", "Security Groups allowing all-protocol egress to ::/0", "int"),
    ("exposed_sg_ids", "Security Group IDs with unrestricted all-protocol egress", "list"),
    ("posture_score", "Security Group egress posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable Security Group egress findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_sg_egress_unrestricted(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_sgs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_sgs is not None:
        sgs = sample_sgs
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        sgs = ec2_client.describe_security_groups().get("SecurityGroups", [])

    v4_cnt = 0
    v6_cnt = 0
    exposed: list[str] = []
    findings: list[str] = []

    for sg in sgs:
        gid = str(sg.get("GroupId", "unknown"))
        gname = str(sg.get("GroupName", ""))
        v4_hit = False
        v6_hit = False
        for perm in sg.get("IpPermissionsEgress", []) or []:
            if str(perm.get("IpProtocol", "")) != "-1":
                continue
            if any(str(r.get("CidrIp", "")) == _ANY_IPV4 for r in perm.get("IpRanges", []) or []):
                v4_hit = True
            if any(str(r.get("CidrIpv6", "")) == _ANY_IPV6 for r in perm.get("Ipv6Ranges", []) or []):
                v6_hit = True
        if v4_hit:
            v4_cnt += 1
            exposed.append(gid)
            findings.append(f"Security Group {gid} ({gname}) permits unrestricted all-protocol IPv4 egress to {_ANY_IPV4} (NIST SC-7(5)).")
        if v6_hit:
            v6_cnt += 1
            if gid not in exposed:
                exposed.append(gid)
            findings.append(f"Security Group {gid} ({gname}) permits unrestricted all-protocol IPv6 egress to {_ANY_IPV6}.")

    score = max(0, 100 - (v4_cnt * 25) - (v6_cnt * 20))
    severity = "HIGH" if (v4_cnt > 0 or v6_cnt > 0) else "PASS"
    return {
        "region": region,
        "total_security_groups": len(sgs),
        "unrestricted_ipv4_egress_sgs": v4_cnt,
        "unrestricted_ipv6_egress_sgs": v6_cnt,
        "exposed_sg_ids": exposed,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Security Group Unrestricted Egress Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **SGs:** `{res['total_security_groups']}` | **All-IPv4 Egress:** `{res['unrestricted_ipv4_egress_sgs']}` | **All-IPv6 Egress:** `{res['unrestricted_ipv6_egress_sgs']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["No Security Groups allow unrestricted all-protocol egress."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-sg-egress-unrestricted-sim/audit")
async def api_audit_sg_egress(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_sg_egress_unrestricted(
        region=str(payload.get("region", "us-east-1")),
        sample_sgs=payload.get("sample_sgs") if isinstance(payload.get("sample_sgs"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-sg-egress-unrestricted-sim/audit.md")
async def ui_audit_sg_egress_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_sg_egress_unrestricted(region=region, sample_sgs=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
