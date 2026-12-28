"""Firewall Enterprise Auditor FWV218C: NetApp ONTAP / Pure Storage / Dell PowerStore Enterprise SAN-NAS FW Auditor."""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS = [
    ("vendor", "Platform vendor", "text"),
    ("zone", "Security zone", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("finding_count", "Number of findings", "int"),
    ("findings", "Audit findings", "list"),
]


def audit_posture(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate NetApp ONTAP / Pure Storage / Dell PowerStore Enterprise SAN-NAS FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "netapp-ontap").strip()
    zone = str(payload.get("zone") or "infra-enclave").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("storage_mgmt_oob_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV218C-01", "severity": "high", "title": "Storage array management LIFs/UI are reachable from general user or untrusted VLANs", "remediation": "Isolate ONTAP/Pure/PowerStore management interfaces on dedicated OOB storage-admin VLANs."})
    if payload.get("snapmirror_replication_encrypted", True) is False:
        score -= 25
        findings.append({"id": "FWV218C-02", "severity": "high", "title": "Inter-cluster SnapMirror/Async replication lacks TLS/IPsec encryption", "remediation": "Enable TLS 1.2+/IPsec encryption on all inter-site storage replication LIFs (TCP/10000-11105)."})
    if payload.get("smb_nfs_legacy_v1_disabled", True) is False:
        score -= 20
        findings.append({"id": "FWV218C-03", "severity": "high", "title": "Storage SVMs expose SMBv1 or unauthenticated NFSv3 to broad subnets", "remediation": "Disable SMBv1, require SMBv3 signing/encryption, and restrict NFSv4.1 Kerberos export policies."})
    if payload.get("iscsi_vlan_isolated_chap", True) is False:
        score -= 15
        findings.append({"id": "FWV218C-04", "severity": "medium", "title": "iSCSI data-plane VLAN is routable from non-hypervisor subnets", "remediation": "Keep iSCSI VLANs non-routed/L2-isolated to hypervisor hosts with mutual CHAP."})
    if payload.get("immutable_snapshot_lock_enabled", True) is False:
        score -= 10
        findings.append({"id": "FWV218C-05", "severity": "low", "title": "Anti-ransomware immutable snapshot/SafeMode lock is not enabled", "remediation": "Enable SnapLock/SafeMode multi-admin verification to protect backups from tampering."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.enterprise_san_nas_storage.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-netapp-ontap-pure-powerstore-san/audit")
async def api_audit(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_posture(payload))


@router.get("/network/fw-netapp-ontap-pure-powerstore-san/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# NetApp ONTAP / Pure Storage / Dell PowerStore Enterprise SAN-NAS FW Auditor (FWV218C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
