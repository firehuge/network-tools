"""SDN Controller, Cisco ACI / VMware NSX / Catalyst Center Fabric Security Auditor (NIST CM-7 / AC-6 / SC-7).

Audits Cisco APIC/ACI, VMware NSX-T Manager, Cisco Catalyst Center, Arista CloudVision, and Meraki/Mist controllers:
- Odd-node HA controller quorum (>= 3 nodes) with encrypted inter-controller replication.
- Southbound control-plane mTLS / TLS 1.3 encryption & certificate pinning (no cleartext OpenFlow/HTTP).
- Default-deny fabric policy enforcement (flags Cisco ACI `vzAny` permit-all or NSX DFW default-allow).
- Dedicated OOB management interface with SAML/OIDC/TACACS+ MFA RBAC (no shared local admin).
- Signed fabric firmware images & encrypted immutable controller configuration snapshots.
- Fabric contract/policy mutation & RBAC audit logs streamed to SIEM.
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

COLS_SDN_CONTROLLER = (
    ("vendor", "Detected or specified SDN fabric controller platform"),
    ("sdn_security_score", "NIST CM-7 / AC-6 / SC-7 SDN controller security score (0-100)", "int"),
    ("sdn_security_grade", "SDN fabric controller letter grade (A-F)"),
    ("stig_sdn_ready", "Whether SDN fabric controller meets DISA SDN STIG & NIST SC-7 baseline", "bool"),
    ("checks", "Per-control quorum, southbound mTLS, default-deny & RBAC check outcomes", "list"),
    ("recommendations", "Prioritized SDN controller hardening actions", "list"),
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
    if any(k in low for k in ("apic", "vzany", "epg", "aci")):
        return "cisco_aci_apic"
    if any(k in low for k in ("nsx-t", "nsx manager", "dfw")):
        return "vmware_nsx"
    if any(k in low for k in ("cloudvision", "cvp", "arista")):
        return "arista_cvp"
    if any(k in low for k in ("catalyst center", "dnac", "mist", "meraki")):
        return "campus_sdn_ctrl"
    return "multi_vendor_sdn"


def audit_sdn_fabric_controller(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SDN fabric controller configuration against NIST CM-7 / AC-6 / SC-7."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Odd-node HA Controller Quorum (>= 3 nodes)
    has_quorum = bool(re.search(r"quorum|cluster[-_ ]?size\s*[:=]?\s*[357]|3-node|5-node|ha[-_ ]?cluster", low))
    if has_quorum:
        checks.append({"control": "controller_ha_quorum", "status": "pass", "detail": "Odd-node (>=3) SDN controller HA quorum configured"})
    else:
        score -= 15
        checks.append({"control": "controller_ha_quorum", "status": "fail", "detail": "No odd-node (>=3) SDN controller HA quorum detected"})
        recs.append("Deploy SDN controllers in an odd-node HA cluster (>= 3 nodes) to maintain control-plane quorum during node loss.")

    # 2. Southbound Control-Plane mTLS / TLS 1.3 Encryption
    has_sb_tls = bool(re.search(r"mtls|tls\s+1\.[23]|southbound.*tls|cert-pinning|ipsec-control", low))
    has_cleartext_sb = bool(re.search(r"openflow.*tcp|http://|cleartext|tls-verify\s+false", low))
    if has_sb_tls and not has_cleartext_sb:
        checks.append({"control": "southbound_mtls_encryption", "status": "pass", "detail": "Southbound controller-to-fabric mTLS / TLS 1.2+ enforced"})
    else:
        score -= 20
        checks.append({"control": "southbound_mtls_encryption", "status": "fail", "detail": "Missing southbound mTLS/TLS or cleartext control channel detected"})
        recs.append("Enforce mTLS / TLS 1.3 on all southbound controller-to-switch channels and disable cleartext HTTP/OpenFlow.")

    # 3. Default-Deny Fabric Policy (no vzAny permit-all or DFW default-allow)
    has_default_deny = bool(re.search(r"default[-_ ]?deny|unenforced\s+false|enforced-vrf|implicit-deny|dfw.*drop", low))
    has_permit_any = bool(re.search(r"vzany.*permit-all|vzany.*common/default|dfw.*default.*allow|unenforced\s+true", low))
    if has_default_deny and not has_permit_any:
        checks.append({"control": "fabric_default_deny_policy", "status": "pass", "detail": "Enforced default-deny fabric contracts with zero vzAny permit-all"})
    else:
        score -= 25
        checks.append({"control": "fabric_default_deny_policy", "status": "fail", "detail": "Missing default-deny fabric enforcement or vzAny permit-all detected"})
        recs.append("Set VRFs to enforced default-deny mode and eliminate `vzAny` permit-all or NSX DFW default-allow rules.")

    # 4. OOB Mgmt & SAML/OIDC/TACACS+ MFA RBAC
    has_rbac = bool(re.search(r"tacacs|saml|oidc|ldap.*tls|mfa|oob-mgmt|mgmt-vrf", low))
    if has_rbac:
        checks.append({"control": "oob_mgmt_and_mfa_rbac", "status": "pass", "detail": "OOB management isolation and SAML/OIDC/TACACS+ RBAC enabled"})
    else:
        score -= 15
        checks.append({"control": "oob_mgmt_and_mfa_rbac", "status": "fail", "detail": "No OOB management or centralized SAML/TACACS+ RBAC detected"})
        recs.append("Pin controller GUI/API to OOB management and enforce centralized SAML/OIDC or TACACS+ RBAC with MFA.")

    # 5. Encrypted Immutable Controller Backups & Signed Firmware
    has_backup_sig = bool(re.search(r"encrypted-backup|snapshot.*aes|immutable|firmware-sign|image-verify|sha256", low))
    if has_backup_sig:
        checks.append({"control": "encrypted_backup_and_signed_fw", "status": "pass", "detail": "Encrypted controller snapshots and firmware signature verification enabled"})
    else:
        score -= 15
        checks.append({"control": "encrypted_backup_and_signed_fw", "status": "fail", "detail": "No encrypted controller snapshot or signed firmware verification detected"})
        recs.append("Schedule AES-256 encrypted off-box controller snapshots and verify cryptographic signatures on all fabric firmware images.")

    # 6. Fabric Policy-Change Audit Logging to SIEM
    has_siem = bool(re.search(r"syslog|siem|audit-log|external-logging|snmpv3", low))
    if has_siem:
        checks.append({"control": "sdn_policy_siem_logging", "status": "pass", "detail": "SDN fabric contract changes and RBAC audit logs streamed to SIEM"})
    else:
        score -= 10
        checks.append({"control": "sdn_policy_siem_logging", "status": "fail", "detail": "No SDN controller audit logging to SIEM detected"})
        recs.append("Stream APIC/NSX/controller RBAC logins and fabric contract mutations to central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "sdn_security_score": score,
        "sdn_security_grade": _grade(score),
        "stig_sdn_ready": score >= 80 and not has_permit_any and not has_cleartext_sb,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_sdn_fabric_controller_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SDN Fabric Controller Security Audit (NIST CM-7 / AC-6 / SC-7)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **SDN Controller Score:** **{res['sdn_security_score']} / 100 ({res['sdn_security_grade']})**",
        f"- **DISA SDN STIG / NIST SC-7 Ready:** `{'YES' if res['stig_sdn_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/sdn-fabric-controller/audit")
async def api_sdn_fabric_controller_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_sdn_fabric_controller(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/sdn-fabric-controller/audit.md")
async def ui_sdn_fabric_controller_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_sdn_fabric_controller(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported SDN Fabric Controller Security Audit ({res['sdn_security_score']}/100)")
    return Response(
        render_sdn_fabric_controller_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-sdn-fabric-controller-audit.md"'},
    )
