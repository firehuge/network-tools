"""FWV256D: Moto Sandbox AWS EC2 Instance IAM Profile & IMDSv2 Enforcement Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_instances", "Total EC2 instances inspected", "int"),
    ("missing_iam_profile_instances", "Instances lacking an IAM instance profile (static-key risk)", "int"),
    ("imdsv1_enabled_instances", "Instances not enforcing IMDSv2 (HttpTokens=required)", "int"),
    ("public_ipv4_instances", "Instances with a direct PublicIpAddress attached", "int"),
    ("posture_score", "EC2 instance IAM & IMDSv2 posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable EC2 instance IAM/IMDSv2 findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_iam_instance_profile(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_instances: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    instances: list[dict[str, Any]] = []
    if sample_instances is not None:
        instances = sample_instances
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        for resv in ec2_client.describe_instances().get("Reservations", []):
            instances.extend(resv.get("Instances", []))

    no_iam = 0
    imdsv1 = 0
    pub_ip = 0
    findings: list[str] = []

    for inst in instances:
        iid = str(inst.get("InstanceId", "unknown"))
        if not inst.get("IamInstanceProfile"):
            no_iam += 1
            findings.append(f"EC2 instance {iid} has no IAM instance profile attached (attach least-privilege role instead of static keys).")
        meta = inst.get("MetadataOptions", {}) or {}
        if str(meta.get("HttpTokens", "")).lower() != "required":
            imdsv1 += 1
            findings.append(f"EC2 instance {iid} allows IMDSv1 (HttpTokens != required); enforce IMDSv2 against SSRF.")
        if str(inst.get("PublicIpAddress", "")).strip():
            pub_ip += 1
            findings.append(f"EC2 instance {iid} has a direct PublicIpAddress; front workloads behind ALB/NLB/WAF.")

    score = max(0, 100 - (imdsv1 * 30) - (no_iam * 20) - (pub_ip * 15))
    severity = "HIGH" if (imdsv1 > 0 or (no_iam > 0 and pub_ip > 0)) else ("MEDIUM" if (no_iam > 0 or pub_ip > 0) else "PASS")
    return {
        "region": region,
        "total_instances": len(instances),
        "missing_iam_profile_instances": no_iam,
        "imdsv1_enabled_instances": imdsv1,
        "public_ipv4_instances": pub_ip,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Instance IAM Profile & IMDSv2 Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Instances:** `{res['total_instances']}` | **No IAM Profile:** `{res['missing_iam_profile_instances']}` | **IMDSv1:** `{res['imdsv1_enabled_instances']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All EC2 instances carry IAM roles, enforce IMDSv2, and stay private."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-iam-instance-profile-sim/audit")
async def api_audit_iam_inst(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_iam_instance_profile(
        region=str(payload.get("region", "us-east-1")),
        sample_instances=payload.get("sample_instances") if isinstance(payload.get("sample_instances"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-iam-instance-profile-sim/audit.md")
async def ui_audit_iam_inst_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_iam_instance_profile(region=region, sample_instances=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
