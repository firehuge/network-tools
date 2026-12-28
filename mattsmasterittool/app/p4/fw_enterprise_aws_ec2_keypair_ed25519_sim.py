"""FWV254B: Moto Sandbox AWS EC2 SSH Key Pair Algorithm & Governance Tag Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_keypairs", "Total EC2 SSH key pairs inspected", "int"),
    ("legacy_rsa_keypairs", "Key pairs using legacy RSA instead of Ed25519", "int"),
    ("untagged_keypairs", "Key pairs missing ownership or governance tags", "int"),
    ("posture_score", "EC2 SSH key pair posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable EC2 key pair findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_keypair_ed25519(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_keypairs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_keypairs is not None:
        kps = sample_keypairs
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        kps = ec2_client.describe_key_pairs().get("KeyPairs", [])

    rsa_cnt = 0
    untagged = 0
    findings: list[str] = []

    for kp in kps:
        name = str(kp.get("KeyName", "unknown"))
        ktype = str(kp.get("KeyType", "rsa")).lower()
        tags = kp.get("Tags", []) or []
        if ktype != "ed25519":
            rsa_cnt += 1
            findings.append(f"EC2 key pair '{name}' uses '{ktype}' instead of modern Ed25519 (or AWS SSM Session Manager keyless access).")
        if not tags:
            untagged += 1
            findings.append(f"EC2 key pair '{name}' has no governance/owner tags for rotation tracking.")

    score = max(0, 100 - (rsa_cnt * 20) - (untagged * 10))
    severity = "HIGH" if (rsa_cnt > 0 and untagged > 0) else ("MEDIUM" if (rsa_cnt > 0 or untagged > 0) else "PASS")
    return {
        "region": region,
        "total_keypairs": len(kps),
        "legacy_rsa_keypairs": rsa_cnt,
        "untagged_keypairs": untagged,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 SSH Key Pair Algorithm & Governance Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Total Key Pairs:** `{res['total_keypairs']}` | **Legacy RSA:** `{res['legacy_rsa_keypairs']}` | **Untagged:** `{res['untagged_keypairs']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All EC2 key pairs use Ed25519 and carry governance tags."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-keypair-ed25519-sim/audit")
async def api_audit_keypairs(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_keypair_ed25519(
        region=str(payload.get("region", "us-east-1")),
        sample_keypairs=payload.get("sample_keypairs") if isinstance(payload.get("sample_keypairs"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-keypair-ed25519-sim/audit.md")
async def ui_audit_keypairs_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_keypair_ed25519(region=region, sample_keypairs=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
