"""FWV256B: Moto Sandbox AWS EC2 EBS Snapshot Public Share & Encryption Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_self_snapshots", "Total self-owned EBS snapshots inspected", "int"),
    ("public_snapshots", "Self-owned snapshots shared with Group=all", "int"),
    ("unencrypted_snapshots", "Self-owned snapshots with Encrypted=False", "int"),
    ("exposed_snapshot_ids", "Snapshot IDs with public-share or encryption findings", "list"),
    ("posture_score", "EBS snapshot perimeter posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable EBS snapshot findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_ec2_snapshot_public_share(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_snapshots: list[dict[str, Any]] | None = None,
    snapshot_ids: list[str] | None = None,
) -> dict[str, Any]:
    snaps: list[dict[str, Any]] = []
    if sample_snapshots is not None:
        snaps = sample_snapshots
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        kwargs = {"SnapshotIds": snapshot_ids} if snapshot_ids else {"OwnerIds": ["self"]}
        raw_snaps = ec2_client.describe_snapshots(**kwargs).get("Snapshots", [])
        for sp in raw_snaps:
            sid = sp.get("SnapshotId", "")
            perms = []
            if sid:
                perms = ec2_client.describe_snapshot_attribute(
                    SnapshotId=sid, Attribute="createVolumePermission"
                ).get("CreateVolumePermissions", [])
            entry = dict(sp)
            entry["_perms"] = perms
            snaps.append(entry)

    pub_cnt = 0
    unenc_cnt = 0
    exposed: list[str] = []
    findings: list[str] = []

    for sp in snaps:
        sid = str(sp.get("SnapshotId", "unknown"))
        perms = sp.get("_perms", []) or []
        is_pub = any(str(p.get("Group", "")).lower() == "all" for p in perms)
        if is_pub:
            pub_cnt += 1
            exposed.append(sid)
            findings.append(f"EBS snapshot {sid} is publicly shared (Group=all); revoke public createVolumePermission (CIS AWS 2.2.2).")
        if not bool(sp.get("Encrypted", False)):
            unenc_cnt += 1
            if sid not in exposed:
                exposed.append(sid)
            findings.append(f"EBS snapshot {sid} is unencrypted (Encrypted=False; NIST SC-28).")

    score = max(0, 100 - (pub_cnt * 45) - (unenc_cnt * 20))
    severity = "HIGH" if pub_cnt > 0 else ("MEDIUM" if unenc_cnt > 0 else "PASS")
    return {
        "region": region,
        "total_self_snapshots": len(snaps),
        "public_snapshots": pub_cnt,
        "unencrypted_snapshots": unenc_cnt,
        "exposed_snapshot_ids": exposed,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 EBS Snapshot Public-Share & Encryption Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Self Snapshots:** `{res['total_self_snapshots']}` | **Public:** `{res['public_snapshots']}` | **Unencrypted:** `{res['unencrypted_snapshots']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All self-owned EBS snapshots are private and encrypted."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-snapshot-public-share-sim/audit")
async def api_audit_snapshots(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_snapshot_public_share(
        region=str(payload.get("region", "us-east-1")),
        sample_snapshots=payload.get("sample_snapshots") if isinstance(payload.get("sample_snapshots"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-snapshot-public-share-sim/audit.md")
async def ui_audit_snapshots_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_ec2_snapshot_public_share(region=region, sample_snapshots=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
