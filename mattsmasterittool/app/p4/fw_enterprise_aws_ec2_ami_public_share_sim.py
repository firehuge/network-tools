"""FWV254C: Moto Sandbox AWS EC2 Private AMI Public-Share & Unencrypted Block-Device Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_self_amis", "Total self-owned EC2 AMIs inspected", "int"),
    ("public_amis", "Self-owned AMIs with Public=True launch permission", "int"),
    ("unencrypted_ebs_amis", "Self-owned AMIs with unencrypted EBS block device mappings", "int"),
    ("exposed_ami_ids", "AMI IDs with public or unencrypted findings", "list"),
    ("posture_score", "EC2 AMI exposure posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable EC2 AMI findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_ami_public_share(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_images: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_images is not None:
        images = sample_images
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        images = ec2_client.describe_images(Owners=["self"]).get("Images", [])

    pub_cnt = 0
    unenc_cnt = 0
    exposed: list[str] = []
    findings: list[str] = []

    for img in images:
        aid = str(img.get("ImageId", "unknown"))
        if bool(img.get("Public", False)):
            pub_cnt += 1
            exposed.append(aid)
            findings.append(f"Self-owned AMI {aid} has Public=True launch permission; revoke global launch access (NIST AC-3).")
        bdms = img.get("BlockDeviceMappings", []) or []
        has_unenc = any(isinstance(b.get("Ebs"), dict) and not bool(b["Ebs"].get("Encrypted", False)) for b in bdms)
        if has_unenc:
            unenc_cnt += 1
            if aid not in exposed:
                exposed.append(aid)
            findings.append(f"Self-owned AMI {aid} contains an unencrypted EBS block device mapping (NIST SC-28).")

    score = max(0, 100 - (pub_cnt * 40) - (unenc_cnt * 20))
    severity = "HIGH" if pub_cnt > 0 else ("MEDIUM" if unenc_cnt > 0 else "PASS")
    return {
        "region": region,
        "total_self_amis": len(images),
        "public_amis": pub_cnt,
        "unencrypted_ebs_amis": unenc_cnt,
        "exposed_ami_ids": exposed,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Private AMI Public-Share & Encryption Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Self AMIs:** `{res['total_self_amis']}` | **Public:** `{res['public_amis']}` | **Unencrypted EBS:** `{res['unencrypted_ebs_amis']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All self-owned AMIs are private and use encrypted EBS mappings."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-ami-public-share-sim/audit")
async def api_audit_amis(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_ami_public_share(
        region=str(payload.get("region", "us-east-1")),
        sample_images=payload.get("sample_images") if isinstance(payload.get("sample_images"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-ami-public-share-sim/audit.md")
async def ui_audit_amis_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_ami_public_share(region=region, sample_images=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
