"""FWV253C: Moto Sandbox AWS EC2 EBS Default Encryption & Unencrypted Volume Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("ebs_encryption_by_default", "Whether EC2 EBS default encryption is enabled", "bool"),
    ("total_volumes", "Total EBS volumes inspected", "int"),
    ("unencrypted_volumes", "Number of unencrypted EBS volumes", "int"),
    ("missing_kms_key_volumes", "Encrypted volumes missing an explicit KMS key ID", "int"),
    ("posture_score", "EBS encryption posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable EBS encryption findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_ebs_default_enc(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_default_enabled: bool | None = None,
    sample_volumes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_default_enabled is not None and sample_volumes is not None:
        default_enc = bool(sample_default_enabled)
        volumes = sample_volumes
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        default_enc = bool(ec2_client.get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False))
        volumes = ec2_client.describe_volumes().get("Volumes", [])

    unenc = 0
    missing_kms = 0
    findings: list[str] = []
    if not default_enc:
        findings.append(f"Region {region} has EC2 EBS encryption-by-default DISABLED (CIS AWS 2.2.1 / NIST SC-28).")

    for vol in volumes:
        vid = vol.get("VolumeId", "unknown")
        if not bool(vol.get("Encrypted", False)):
            unenc += 1
            findings.append(f"EBS volume {vid} is unencrypted (Encrypted=False).")
        elif not str(vol.get("KmsKeyId", "")).strip():
            missing_kms += 1
            findings.append(f"EBS volume {vid} is encrypted without an explicit customer-managed KmsKeyId.")

    score = max(0, 100 - (0 if default_enc else 35) - (unenc * 25) - (missing_kms * 5))
    severity = "HIGH" if (not default_enc or unenc > 0) else ("MEDIUM" if missing_kms > 0 else "PASS")
    return {
        "region": region,
        "ebs_encryption_by_default": default_enc,
        "total_volumes": len(volumes),
        "unencrypted_volumes": unenc,
        "missing_kms_key_volumes": missing_kms,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 EBS Default Encryption & Volume Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Default Encryption:** `{res['ebs_encryption_by_default']}` | **Total Volumes:** `{res['total_volumes']}` | **Unencrypted:** `{res['unencrypted_volumes']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["EBS default encryption is enabled and all volumes are encrypted."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-ebs-default-enc-sim/audit")
async def api_audit_ebs_enc(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_ebs_default_enc(
        region=str(payload.get("region", "us-east-1")),
        sample_default_enabled=bool(payload.get("sample_default_enabled", False)),
        sample_volumes=payload.get("sample_volumes") if isinstance(payload.get("sample_volumes"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-ebs-default-enc-sim/audit.md")
async def ui_audit_ebs_enc_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_ebs_default_enc(region=region, sample_default_enabled=True, sample_volumes=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
