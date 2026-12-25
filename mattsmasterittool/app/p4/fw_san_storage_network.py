"""Data Center Storage Network (SAN, iSCSI, Fibre Channel & NVMe-oF) Auditor (NIST SP 800-209).

Audits Brocade FOS, Cisco MDS NX-OS, and iSCSI / NVMe-oF storage-fabric network configs:
- Dedicated storage VLAN / VSAN / VRF isolation (no routing to untrusted or corporate user planes).
- Strict Fibre Channel WWN single-initiator zoning (`default-zone deny`) or iSCSI mutual-CHAP / IQN ACLs.
- Storage transit encryption (FC-SP / DH-CHAP / link-encryption or TLS 1.3 / IPsec for iSCSI & NVMe-oF).
- Hardened storage-switch management plane (SSHv2/HTTPS/TACACS+, no Telnet/HTTP).
- Isolated replication / immutable-snapshot network path (ransomware containment).
- SAN zone-change, FC login-failure, and iSCSI auth syslog forwarding to SIEM.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_SAN_STORAGE_NETWORK = (
    ("vendor", "Detected or specified SAN / storage-network platform"),
    ("san_security_score", "NIST SP 800-209 storage-network security score (0-100)", "int"),
    ("san_security_grade", "Storage-network security letter grade (A-F)"),
    ("nist_800_209_ready", "Whether storage fabric meets NIST SP 800-209 baseline", "bool"),
    ("checks", "Per-control SAN/iSCSI/NVMe-oF security check outcomes", "list"),
    ("recommendations", "Prioritized storage-network hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("vsan database", "cisco mds", "zone default-zone")):
        return "cisco_mds"
    if any(k in low for k in ("brocade", "fos", "defzone", "cfgshow")):
        return "brocade_fos"
    if any(k in low for k in ("nvme-of", "nvmet", "tls-psk")):
        return "nvme_of"
    if any(k in low for k in ("iscsi", "iqn.", "mutual-chap")):
        return "iscsi_san"
    return "generic"


def audit_san_storage_network(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SAN, Fibre Channel, iSCSI & NVMe-oF storage network security (NIST SP 800-209)."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty SAN / storage-network configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    storage_exposed = bool(
        re.search(r"\b(?:from\s+(?:untrust|corp|any)\s+to\s+(?:san|iscsi|storage)\s+.*action\s+(?:allow|permit)|iscsi-public)\b", low)
    )
    san_isolated = (
        bool(
            re.search(
                r"\b(?:vsan\s+\d+|storage-vlan|iscsi-vlan|san-vrf|air-gapped-san|dedicated-storage-fabric|zone\s+storage)\b",
                low,
            )
        )
        and not storage_exposed
    )

    default_zone_permit = bool(
        re.search(r"\b(?:default-zone\s+permit|defzone\s+--allaccess|chap\s+none|no-auth-iscsi)\b", low)
    )
    zoning_or_chap = (
        bool(
            re.search(
                r"\b(?:default-zone\s+deny|defzone\s+--noaccess|single-initiator|pwwn|mutual-chap|iqn-acl|lun-masking)\b",
                low,
            )
        )
        and not default_zone_permit
    )

    transit_encrypted = bool(
        re.search(
            r"\b(?:fc-sp|dh-chap|link-encryption|macsec|ipsec|tls\s*1\.3|nvme-tls|tls-psk|aes-256-gcm)\b",
            low,
        )
    )

    insecure_mgmt = bool(re.search(r"\b(?:telnet\s+enable|http\s+server\s+enable|default-password)\b", low))
    mgmt_hardened = (
        bool(re.search(r"\b(?:ssh\s+version\s+2|https-only|tacacs|radius|rbac|role\s+network-admin)\b", low))
        and not insecure_mgmt
    )

    replication_isolated = bool(
        re.search(
            r"\b(?:replication-vlan|replication-vrf|immutable-snapshot|safemode|air-gap-vault|isolated-replication)\b",
            low,
        )
    )

    san_logging = bool(
        re.search(r"\b(?:syslog|siem|auditlog|fc-log|logging\s+server|snmp-server\s+enable\s+traps)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "dedicated_san_vsan_vlan_isolation",
            "status": "pass" if san_isolated else "fail",
            "detail": (
                "Storage traffic isolated on dedicated VSAN/VLAN/VRF unreachable from corporate or internet zones"
                if san_isolated
                else "Dedicated storage VLAN/VSAN isolation missing or exposed to untrusted zones"
            ),
        },
        {
            "check": "fc_default_zone_deny_or_iscsi_mutual_chap",
            "status": "pass" if zoning_or_chap else "fail",
            "detail": (
                "Strict Fibre Channel single-initiator zoning (`default-zone deny`) or iSCSI mutual-CHAP/IQN ACLs enforced"
                if zoning_or_chap
                else "Open `default-zone permit` / unauthenticated iSCSI detected or initiator zoning missing"
            ),
        },
        {
            "check": "storage_transit_encryption_fcsp_tls_ipsec",
            "status": "pass" if transit_encrypted else "fail",
            "detail": (
                "Storage-in-transit encryption (FC-SP/DH-CHAP, MACsec, IPsec, or NVMe/TLS 1.3) enabled"
                if transit_encrypted
                else "Cleartext storage fabric detected (no FC-SP, MACsec, IPsec, or TLS 1.3)"
            ),
        },
        {
            "check": "storage_switch_mgmt_plane_hardened",
            "status": "pass" if mgmt_hardened else "warn",
            "detail": (
                "Storage switch management hardened with SSHv2/HTTPS and centralized RBAC/TACACS+"
                if mgmt_hardened
                else "Storage switch management hardening missing or cleartext Telnet/HTTP enabled"
            ),
        },
        {
            "check": "isolated_replication_and_immutable_vault",
            "status": "pass" if replication_isolated else "warn",
            "detail": (
                "Isolated replication network / immutable-snapshot vault controls configured"
                if replication_isolated
                else "Dedicated replication VLAN/VRF or immutable-snapshot isolation not detected"
            ),
        },
        {
            "check": "san_fabric_events_logged_to_siem",
            "status": "pass" if san_logging else "warn",
            "detail": (
                "SAN zone-change and storage-auth audit logs forwarded to SIEM"
                if san_logging
                else "SAN fabric SIEM syslog forwarding not detected"
            ),
        },
    ]

    weights = {
        "dedicated_san_vsan_vlan_isolation": (25, "Isolate SAN/iSCSI/NVMe-oF fabrics on dedicated non-routable VSANs/VLANs/VRFs (NIST SP 800-209)."),
        "fc_default_zone_deny_or_iscsi_mutual_chap": (25, "Set Fibre Channel `default-zone deny` with single-initiator pWWN zoning, or enforce iSCSI mutual-CHAP + IQN allowlists."),
        "storage_transit_encryption_fcsp_tls_ipsec": (20, "Enable FC-SP/DH-CHAP, MACsec, IPsec, or NVMe-oF TLS 1.3 to encrypt storage traffic in transit (NIST SC-8)."),
        "storage_switch_mgmt_plane_hardened": (10, "Disable Telnet/HTTP on storage switches and enforce SSHv2 + TACACS+/RBAC."),
        "isolated_replication_and_immutable_vault": (10, "Separate storage replication onto a dedicated VRF/VLAN with immutable snapshot retention against ransomware."),
        "san_fabric_events_logged_to_siem": (10, "Forward SAN zone-change, FC login-failure, and iSCSI auth logs to SIEM."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "san_security_score": score,
        "san_security_grade": _grade(score),
        "nist_800_209_ready": san_isolated and zoning_or_chap and transit_encrypted and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_san_storage_network_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Storage Network (SAN, iSCSI, Fibre Channel & NVMe-oF) Security Audit (NIST SP 800-209)",
        "",
        f"- **Platform:** `{res['vendor']}` | **SAN Security Score:** **{res['san_security_score']} / 100 ({res['san_security_grade']})**",
        f"- **NIST SP 800-209 Ready:** `{'YES' if res['nist_800_209_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/san-storage-network/audit")
async def api_network_san_storage_network_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_san_storage_network(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/san-storage-network/audit.md")
async def ui_network_san_storage_network_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_san_storage_network(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported SAN/storage-network security audit ({res['vendor']}, {res['san_security_score']}/100)")
    return Response(
        render_san_storage_network_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-san-storage-network-audit.md"'},
    )
