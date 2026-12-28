"""FWV241C: AWS EC2 EBS Default Encryption, Volumes & Public Snapshot Auditor (sandbox-verified).

Audits AWS EC2 EBS account default encryption, unencrypted EBS volumes, and
publicly shared EBS snapshots (``Group=all``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("ebs_default_encryption", "Whether EBS default encryption is enabled", "bool"),
    ("unencrypted_volumes", "Count of unencrypted EBS volumes", "int"),
    ("public_snapshots", "Count of publicly shared EBS snapshots", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_ebs_snapshot_posture(
    ebs_default_encryption: bool,
    volumes: list[dict[str, Any]],
    snapshots: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unenc_vols = 0
    pub_snaps = 0

    if not ebs_default_encryption:
        findings.append({
            "resource": f"account/{region}",
            "code": "EBS_DEFAULT_ENCRYPTION_DISABLED",
            "severity": "high",
            "detail": f"EBS encryption by default is disabled in {region}.",
            "remediation": "Enable EC2 EBS encryption by default in every active AWS region.",
        })

    for vol in volumes:
        vid = str(vol.get("VolumeId") or "vol-unknown")
        if not bool(vol.get("Encrypted")):
            unenc_vols += 1
            findings.append({
                "resource": vid,
                "code": "EBS_VOLUME_UNENCRYPTED",
                "severity": "high",
                "detail": f"EBS volume {vid} is not encrypted at rest.",
                "remediation": "Snapshot, copy with KMS encryption enabled, and replace the unencrypted volume.",
            })

    for snap in snapshots:
        sid = str(snap.get("SnapshotId") or "snap-unknown")
        perms = snap.get("CreateVolumePermissions") or []
        if any(isinstance(p, dict) and str(p.get("Group") or "").lower() == "all" for p in perms):
            pub_snaps += 1
            findings.append({
                "resource": sid,
                "code": "EBS_SNAPSHOT_PUBLIC",
                "severity": "critical",
                "detail": f"EBS snapshot {sid} is shared publicly (Group=all).",
                "remediation": "Remove public createVolumePermission and enable Block Public Access for EBS snapshots.",
            })

    if pub_snaps > 0:
        sev = "critical"
    elif not ebs_default_encryption or unenc_vols > 0:
        sev = "high"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ebs_snapshot_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "ebs_default_encryption": bool(ebs_default_encryption),
        "unencrypted_volumes": unenc_vols,
        "public_snapshots": pub_snaps,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_ebs_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    def_enc = bool(ec2_client.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"))
    vols = ec2_client.describe_volumes().get("Volumes", [])
    snaps: list[dict[str, Any]] = []
    for s in ec2_client.describe_snapshots(OwnerIds=["self"]).get("Snapshots", []):
        perms = ec2_client.describe_snapshot_attribute(
            SnapshotId=s["SnapshotId"], Attribute="createVolumePermission"
        ).get("CreateVolumePermissions", [])
        item = dict(s)
        item["CreateVolumePermissions"] = perms
        snaps.append(item)
    return audit_ebs_snapshot_posture(def_enc, vols, snaps, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EBS Encryption & Snapshot Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Default Encryption:** {report['ebs_default_encryption']}",
        f"- **Unencrypted Volumes:** {report['unencrypted_volumes']} | **Public Snapshots:** {report['public_snapshots']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean EBS & snapshot posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ebs-snapshot-perimeter/audit")
async def api_audit_ebs_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    def_enc = bool(payload.get("ebs_default_encryption", False))
    vols = payload.get("volumes") if isinstance(payload.get("volumes"), list) else []
    snaps = payload.get("snapshots") if isinstance(payload.get("snapshots"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_ebs_snapshot_posture(def_enc, vols, snaps, region=region))


@router.post("/network/aws-ebs-snapshot-perimeter/audit.md")
async def ui_audit_ebs_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    def_enc = bool(payload.get("ebs_default_encryption", False))
    vols = payload.get("volumes") if isinstance(payload.get("volumes"), list) else []
    snaps = payload.get("snapshots") if isinstance(payload.get("snapshots"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_ebs_snapshot_posture(def_enc, vols, snaps, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
