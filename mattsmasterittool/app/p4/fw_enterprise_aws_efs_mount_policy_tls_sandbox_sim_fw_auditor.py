"""AWS EFS Mount-Target Security Group, Resource Policy & TLS Perimeter Auditor (sandbox Moto sim, FWV237B)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

_ANY_IPV4 = f"{ipaddress.IPv4Address(0)}/0"
_ANY_IPV6 = "::/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("filesystem_count", "Total EFS file systems audited", "int"),
    ("unencrypted_count", "EFS file systems without at-rest encryption", "int"),
    ("tls_policy_missing_count", "EFS file systems missing aws:SecureTransport Deny policy", "int"),
    ("open_nfs_sg_count", "Mount-target security groups exposing TCP/2049 to wildcard CIDRs", "int"),
    ("finding_count", "Total EFS perimeter security findings", "int"),
    ("posture_score", "EFS perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def _policy_enforces_tls(policy_str: str | None) -> bool:
    if not policy_str:
        return False
    try:
        doc = json.loads(policy_str)
    except Exception:
        return False
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if str(st.get("Effect", "")).lower() != "deny":
            continue
        cond = st.get("Condition") or {}
        bool_cond = cond.get("Bool") or {}
        val = bool_cond.get("aws:SecureTransport")
        if val is False or str(val).lower() == "false":
            return True
    return False


def _sg_exposes_nfs_wildcard(sg: dict[str, Any]) -> bool:
    for perm in sg.get("IpPermissions") or []:
        proto = str(perm.get("IpProtocol", ""))
        fp = perm.get("FromPort")
        tp = perm.get("ToPort")
        port_match = proto == "-1" or (
            proto in ("tcp", "6") and fp is not None and tp is not None and int(fp) <= 2049 <= int(tp)
        )
        if not port_match:
            continue
        for r in perm.get("IpRanges") or []:
            if str(r.get("CidrIp", "")) == _ANY_IPV4:
                return True
        for r6 in perm.get("Ipv6Ranges") or []:
            if str(r6.get("CidrIpv6", "")) == _ANY_IPV6:
                return True
    return False


def audit_aws_efs_mount_policy_tls(
    efs_client: Any = None,
    ec2_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit AWS EFS encryption, TLS-in-transit policies, and mount-target NFS security groups."""
    findings: list[dict[str, str]] = []
    filesystems: list[dict[str, Any]] = []
    policies: dict[str, str | None] = {}
    sg_map: dict[str, dict[str, Any]] = {}
    mt_sgs: dict[str, list[str]] = {}

    if snapshot is not None:
        filesystems = list(snapshot.get("FileSystems") or [])
        policies = dict(snapshot.get("Policies") or {})
        for sg in snapshot.get("SecurityGroups") or []:
            sg_map[str(sg.get("GroupId", ""))] = sg
        mt_sgs = dict(snapshot.get("MountTargetSecurityGroups") or {})
    elif efs_client is not None:
        filesystems = list((efs_client.describe_file_systems() or {}).get("FileSystems") or [])
        sg_ids: set[str] = set()
        for fs in filesystems:
            fs_id = str(fs.get("FileSystemId", ""))
            try:
                pol = efs_client.describe_file_system_policy(FileSystemId=fs_id)
                policies[fs_id] = pol.get("Policy")
            except Exception:
                policies[fs_id] = None
            try:
                mts = (efs_client.describe_mount_targets(FileSystemId=fs_id) or {}).get("MountTargets") or []
            except Exception:
                mts = []
            for mt in mts:
                mt_id = str(mt.get("MountTargetId", ""))
                try:
                    sgs = list((efs_client.describe_mount_target_security_groups(MountTargetId=mt_id) or {}).get("SecurityGroups") or [])
                except Exception:
                    sgs = []
                mt_sgs[f"{fs_id}:{mt_id}"] = sgs
                sg_ids.update(sgs)
        if ec2_client is not None and sg_ids:
            resp = ec2_client.describe_security_groups(GroupIds=sorted(sg_ids))
            for sg in resp.get("SecurityGroups") or []:
                sg_map[str(sg.get("GroupId", ""))] = sg

    unencrypted = 0
    tls_missing = 0
    open_nfs = 0

    for fs in filesystems:
        fs_id = str(fs.get("FileSystemId", "unknown"))
        if not bool(fs.get("Encrypted", False)):
            unencrypted += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-28-EFS-UNENCRYPTED",
                "detail": f"EFS {fs_id} is not encrypted at rest.",
                "remediation": "Enable KMS encryption at rest on new EFS file systems and migrate data.",
            })
        if not _policy_enforces_tls(policies.get(fs_id)):
            tls_missing += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-8-EFS-TLS-POLICY-MISSING",
                "detail": f"EFS {fs_id} lacks a resource policy denying non-TLS (aws:SecureTransport=false) mounts.",
                "remediation": "Attach an EFS FileSystemPolicy with Effect=Deny when Bool aws:SecureTransport is false.",
            })

    seen_bad_sgs: set[str] = set()
    for mt_key, sgs in mt_sgs.items():
        for sg_id in sgs:
            sg = sg_map.get(sg_id)
            if sg and _sg_exposes_nfs_wildcard(sg) and sg_id not in seen_bad_sgs:
                seen_bad_sgs.add(sg_id)
                open_nfs += 1
                findings.append({
                    "severity": "critical",
                    "control": "CIS-AWS-EFS-NFS-WILDCARD-SG",
                    "detail": f"EFS mount target {mt_key} security group {sg_id} exposes NFS TCP/2049 to wildcard CIDR.",
                    "remediation": "Restrict TCP/2049 ingress to explicit application security groups only.",
                })

    deduction = sum(
        30 if f["severity"] == "critical" else 20 if f["severity"] == "high" else 10
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "filesystem_count": len(filesystems),
        "unencrypted_count": unencrypted,
        "tls_policy_missing_count": tls_missing,
        "open_nfs_sg_count": open_nfs,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-efs-mount-policy-tls-sandbox/audit")
async def api_audit_aws_efs_mount_policy_tls(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    region = str(payload.get("region") or "us-east-1")
    snapshot = payload.get("snapshot") if isinstance(payload.get("snapshot"), dict) else {}
    return audit_aws_efs_mount_policy_tls(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
