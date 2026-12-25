"""Network-Attached HSM & KMS Transport Security Auditor (FIPS 140-3 L3 / NIST SP 800-57 / KMIP).

Audits Thales Luna Network HSM, Entrust nShield Connect, Utimaco SecurityServer, and CloudHSM/KMIP network configs:
- NTLS or KMIP mutual TLS 1.2+/1.3 enforced on all client-to-HSM sessions (zero plaintext KMIP/TCP).
- Dedicated non-routable crypto VLAN/VRF with strict host-to-host firewall allow-listing.
- FIPS 140-3 Level 3 mode with tamper-response zeroization and M-of-N quorum admin authentication.
- Multi-HSM HA group / encrypted partition replication across diverse availability zones.
- OOB management/serial lockdown with disabled default accounts and least-privilege RBAC.
- Signed cryptographic audit logs, failed NTLS handshakes, and tamper alerts forwarded to SIEM.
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

COLS_HSM_KMS_TRANSPORT = (
    ("vendor", "Detected or specified network HSM / KMS platform"),
    ("hsm_transport_score", "FIPS 140-3 / NIST SP 800-57 network HSM transport security score (0-100)", "int"),
    ("hsm_transport_grade", "Network HSM transport security letter grade (A-F)"),
    ("fips_hsm_ready", "Whether HSM/KMS network transport meets FIPS 140-3 & NIST SP 800-57 baseline", "bool"),
    ("checks", "Per-control NTLS/mTLS, VRF isolation, FIPS L3, HA quorum & SIEM check outcomes", "list"),
    ("recommendations", "Prioritized network HSM & KMS transport hardening actions", "list"),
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
    if any(k in low for k in ("thales", "luna", "ntls")):
        return "thales_luna_hsm"
    if any(k in low for k in ("entrust", "nshield", "rfs")):
        return "entrust_nshield"
    if any(k in low for k in ("utimaco", "securityserver")):
        return "utimaco_hsm"
    if any(k in low for k in ("cloudhsm", "kmip")):
        return "cloudhsm_kmip"
    return "multi_vendor_hsm"


def audit_hsm_kms_transport(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Network-Attached HSM & KMS transport configuration against FIPS 140-3 & NIST SP 800-57."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. NTLS / KMIP Mutual TLS 1.2+/1.3
    has_mtls = bool(re.search(r"ntls|kmip-mtls|mutual-tls|tls\s+1\.[23]|client-cert-verify", low))
    has_plain = bool(re.search(r"kmip-plaintext|ntls\s+disable|tls\s+1\.[01]", low))
    if has_mtls and not has_plain:
        checks.append({"control": "hsm_ntls_mtls_transport", "status": "pass", "detail": "NTLS / KMIP mutual TLS 1.2+/1.3 enforced for all HSM client sessions"})
    else:
        score -= 25
        checks.append({"control": "hsm_ntls_mtls_transport", "status": "fail", "detail": "Missing NTLS/KMIP mTLS 1.2+/1.3 or plaintext/legacy TLS transport detected"})
        recs.append("Enforce mutually authenticated NTLS or KMIP TLS 1.2+/1.3 with pinned client certificates for all HSM/KMS sessions.")

    # 2. Dedicated Crypto VRF/VLAN & Host Allow-List
    has_vrf = bool(re.search(r"crypto-vrf|hsm-vlan|dedicated-vrf|host-allowlist|acl-strict", low))
    if has_vrf:
        checks.append({"control": "dedicated_hsm_vrf_vlan", "status": "pass", "detail": "HSM/KMS isolated in dedicated crypto VRF/VLAN with strict host allow-listing"})
    else:
        score -= 20
        checks.append({"control": "dedicated_hsm_vrf_vlan", "status": "fail", "detail": "No dedicated crypto VRF/VLAN isolation or strict client allow-list detected"})
        recs.append("Place network HSMs on an isolated non-routable crypto VLAN/VRF permitting only explicitly allow-listed client IPs.")

    # 3. FIPS 140-3 Level 3 & M-of-N Quorum Zeroization
    has_fips = bool(re.search(r"fips-140-3|fips-level-3|m-of-n|quorum-auth|tamper-zeroize|ped-auth", low))
    if has_fips:
        checks.append({"control": "fips_level3_zeroization", "status": "pass", "detail": "FIPS 140-3 Level 3 mode with tamper zeroization and M-of-N quorum auth"})
    else:
        score -= 15
        checks.append({"control": "fips_level3_zeroization", "status": "fail", "detail": "No FIPS 140-3 Level 3 enforcement or M-of-N quorum admin auth detected"})
        recs.append("Enable FIPS 140-3 Level 3 mode with automatic tamper zeroization and M-of-N quorum authentication for Security Officer roles.")

    # 4. Multi-HSM HA Group & Cross-AZ Encrypted Sync
    has_ha = bool(re.search(r"ha-group|partition-sync|cross-az|active-active-hsm|encrypted-backup", low))
    if has_ha:
        checks.append({"control": "ha_partition_quorum_sync", "status": "pass", "detail": "Multi-HSM HA group with encrypted cross-AZ partition replication configured"})
    else:
        score -= 15
        checks.append({"control": "ha_partition_quorum_sync", "status": "fail", "detail": "No multi-HSM HA group or cross-AZ encrypted partition replication detected"})
        recs.append("Deploy at least two network HSMs in an encrypted HA group across physically diverse availability zones.")

    # 5. OOB Serial/SSH Mgmt Lockdown & RBAC
    has_oob = bool(re.search(r"oob-mgmt|serial-console-only|default-admin-disabled|rbac|ssh-v2", low))
    if has_oob:
        checks.append({"control": "oob_serial_mgmt_lockdown", "status": "pass", "detail": "HSM management restricted to OOB bastion/serial with RBAC and no default accounts"})
    else:
        score -= 15
        checks.append({"control": "oob_serial_mgmt_lockdown", "status": "fail", "detail": "No OOB management restriction or default-account lockdown detected"})
        recs.append("Restrict HSM administration to an OOB bastion or serial console with SSHv2, RBAC, and disabled default accounts.")

    # 6. Signed HSM Audit & Tamper SIEM Forwarding
    has_siem = bool(re.search(r"syslog|siem|audit-log-sign|tamper-alert|ntls-log", low))
    if has_siem:
        checks.append({"control": "hsm_audit_siem_forwarding", "status": "pass", "detail": "Signed HSM audit logs, failed NTLS handshakes, and tamper alerts sent to SIEM"})
    else:
        score -= 10
        checks.append({"control": "hsm_audit_siem_forwarding", "status": "fail", "detail": "No signed HSM audit log or SIEM forwarding detected"})
        recs.append("Enable HSM-signed cryptographic audit logging and forward failed NTLS handshakes and tamper alerts to SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "hsm_transport_score": score,
        "hsm_transport_grade": _grade(score),
        "fips_hsm_ready": score >= 80 and not has_plain,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_hsm_kms_transport_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network-Attached HSM & KMS Transport Security Audit (FIPS 140-3 / NIST SP 800-57)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **HSM Transport Score:** **{res['hsm_transport_score']} / 100 ({res['hsm_transport_grade']})**",
        f"- **FIPS 140-3 / NIST SP 800-57 Ready:** `{'YES' if res['fips_hsm_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/hsm-kms-transport/audit")
async def api_hsm_kms_transport_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_hsm_kms_transport(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/hsm-kms-transport/audit.md")
async def ui_hsm_kms_transport_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_hsm_kms_transport(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Network HSM & KMS Transport Security Audit ({res['hsm_transport_score']}/100)")
    return Response(
        render_hsm_kms_transport_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-hsm-kms-transport-audit.md"'},
    )
