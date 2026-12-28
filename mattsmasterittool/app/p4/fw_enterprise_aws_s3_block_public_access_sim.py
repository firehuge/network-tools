"""FWV257B: Moto Sandbox AWS S3 Public Access Block & Versioning Perimeter Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_buckets", "Total S3 buckets inspected", "int"),
    ("missing_pab_buckets", "Buckets lacking full 4-flag Public Access Block", "int"),
    ("unversioned_buckets", "Buckets without Enabled versioning", "int"),
    ("exposed_bucket_names", "Bucket names missing Public Access Block or versioning", "list"),
    ("posture_score", "S3 Public Access Block posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable S3 Public Access Block findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_s3_block_public_access(
    s3_client: Any = None,
    region: str = "us-east-1",
    sample_buckets: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    buckets: list[dict[str, Any]] = []
    if sample_buckets is not None:
        buckets = sample_buckets
    else:
        if s3_client is None:
            import boto3

            s3_client = boto3.client("s3", region_name=region)
        for b in s3_client.list_buckets().get("Buckets", []):
            bname = b.get("Name", "")
            try:
                cfg = s3_client.get_public_access_block(Bucket=bname).get("PublicAccessBlockConfiguration", {})
            except Exception:
                cfg = {}
            ver = s3_client.get_bucket_versioning(Bucket=bname).get("Status", "")
            buckets.append({"Name": bname, "PublicAccessBlock": cfg, "Versioning": ver})

    no_pab = 0
    no_ver = 0
    exposed: list[str] = []
    findings: list[str] = []

    for b in buckets:
        bname = str(b.get("Name", "unknown"))
        cfg = b.get("PublicAccessBlock", {}) or {}
        if not all(bool(cfg.get(k, False)) for k in _PAB_KEYS):
            no_pab += 1
            exposed.append(bname)
            findings.append(f"S3 bucket '{bname}' does not enforce all 4 Public Access Block flags (CIS AWS 2.1.4).")
        if str(b.get("Versioning", "")).lower() != "enabled":
            no_ver += 1
            if bname not in exposed:
                exposed.append(bname)
            findings.append(f"S3 bucket '{bname}' does not have Versioning Enabled (ransomware/accidental delete risk).")

    score = max(0, 100 - (no_pab * 35) - (no_ver * 15))
    severity = "HIGH" if no_pab > 0 else ("MEDIUM" if no_ver > 0 else "PASS")
    return {
        "region": region,
        "total_buckets": len(buckets),
        "missing_pab_buckets": no_pab,
        "unversioned_buckets": no_ver,
        "exposed_bucket_names": exposed,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS S3 Public Access Block & Versioning Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Buckets:** `{res['total_buckets']}` | **Missing PAB:** `{res['missing_pab_buckets']}` | **Unversioned:** `{res['unversioned_buckets']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All S3 buckets enforce full Public Access Block and Versioning."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-s3-block-public-access-sim/audit")
async def api_audit_s3_pab(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_s3_block_public_access(
        region=str(payload.get("region", "us-east-1")),
        sample_buckets=payload.get("sample_buckets") if isinstance(payload.get("sample_buckets"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-s3-block-public-access-sim/audit.md")
async def ui_audit_s3_pab_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_s3_block_public_access(region=region, sample_buckets=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
