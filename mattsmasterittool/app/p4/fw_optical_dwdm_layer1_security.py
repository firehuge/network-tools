"""Optical DWDM / OTN Layer-1 Transport Encryption & Fiber-Tap Security Auditor (NIST SC-8 / NSA CSfC).

Audits Ciena Waveserver, Infinera GX, Cisco NCS, and ADVA FSP Layer-1 optical transport configs:
- Wire-speed AES-256-GCM Layer-1 OTN/DWDM encryption enabled (zero cleartext dark-fiber spans).
- Automated cryptographic key rotation (<= 60 min) with X.509/PSK peer authentication or QKD/PQC hybrid.
- OTDR fiber-tap / optical-power-drop intrusion detection & automatic laser shutdown / alarm triggers.
- Diverse physical fiber path protection (1+1 optical path protection / ASON restoration).
- Dedicated OOB DCN management plane with TLS/SSHv2 + TACACS+ RBAC.
- Optical security, key-rotation, and fiber-loss alarms streamed to SIEM/NMS.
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

COLS_OPTICAL_DWDM_L1 = (
    ("vendor", "Detected or specified optical DWDM/OTN transport platform"),
    ("optical_l1_score", "NIST SC-8 / NSA CSfC Layer-1 optical encryption security score (0-100)", "int"),
    ("optical_l1_grade", "Layer-1 optical security letter grade (A-F)"),
    ("csfc_optical_ready", "Whether DWDM/OTN transport meets NIST SC-8 & NSA CSfC L1 baseline", "bool"),
    ("checks", "Per-control AES-256-GCM, key-rotation, OTDR fiber-tap & path-diversity check outcomes", "list"),
    ("recommendations", "Prioritized optical Layer-1 hardening actions", "list"),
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
    if any(k in low for k in ("waveserver", "ciena", "saos")):
        return "ciena_waveserver"
    if any(k in low for k in ("infinera", "gx-series")):
        return "infinera_gx"
    if any(k in low for k in ("cisco ncs", "ncs1000", "ncs2000")):
        return "cisco_ncs"
    if any(k in low for k in ("adva", "fsp3000")):
        return "adva_fsp"
    return "multi_vendor_dwdm"


def audit_optical_dwdm_layer1(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Optical DWDM / OTN Layer-1 configuration against NIST SC-8 & NSA CSfC."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Wire-speed AES-256-GCM L1 Encryption
    has_l1_enc = bool(re.search(r"aes-?256-?gcm|otn-encrypt|l1-encryption\s+enable|fips-140-3", low))
    has_clear = bool(re.search(r"encryption\s+(disable|off|none)|cleartext-fiber", low))
    if has_l1_enc and not has_clear:
        checks.append({"control": "l1_aes256_gcm_encryption", "status": "pass", "detail": "Wire-speed AES-256-GCM Layer-1 optical encryption enforced"})
    else:
        score -= 25
        checks.append({"control": "l1_aes256_gcm_encryption", "status": "fail", "detail": "Missing AES-256-GCM Layer-1 encryption or cleartext span detected"})
        recs.append("Enable FIPS 140-3 validated wire-speed AES-256-GCM Layer-1 encryption on all inter-DC dark-fiber DWDM spans.")

    # 2. Automated Key Rotation & Peer Auth
    has_krot = bool(re.search(r"key-?rotation|rekey-interval|dh-group|x509|qkd|pqc-key", low))
    if has_krot:
        checks.append({"control": "optical_key_rotation", "status": "pass", "detail": "Automated optical key rotation and X.509/QKD peer authentication enabled"})
    else:
        score -= 20
        checks.append({"control": "optical_key_rotation", "status": "fail", "detail": "No automated optical key-rotation schedule or peer authentication detected"})
        recs.append("Configure automated optical rekeying (<= 60 minutes) with mutually authenticated X.509 certificates or QKD/PQC key exchange.")

    # 3. OTDR Fiber-Tap / Optical-Power-Drop Intrusion Detection
    has_otdr = bool(re.search(r"otdr|fiber-tap|optical-power-drop|los-alarm|intrusion-threshold|rx-power-low", low))
    if has_otdr:
        checks.append({"control": "otdr_fiber_tap_detection", "status": "pass", "detail": "OTDR / optical-power-drop fiber-tap intrusion monitoring enabled"})
    else:
        score -= 15
        checks.append({"control": "otdr_fiber_tap_detection", "status": "fail", "detail": "No OTDR or optical-power-drop fiber-tap detection detected"})
        recs.append("Enable continuous OTDR and tight optical-power-drop thresholds to alert immediately on passive fiber bend-taps.")

    # 4. Diverse Physical Fiber Path Protection (1+1 / ASON)
    has_div = bool(re.search(r"1\+1|path-protection|diverse-path|ason|optical-protection-switch", low))
    if has_div:
        checks.append({"control": "diverse_fiber_protection", "status": "pass", "detail": "1+1 diverse physical fiber path protection configured"})
    else:
        score -= 15
        checks.append({"control": "diverse_fiber_protection", "status": "fail", "detail": "No 1+1 diverse optical path protection detected"})
        recs.append("Configure 1+1 optical path protection across physically diverse conduit routes for sub-50ms fiber-cut recovery.")

    # 5. OOB DCN Management & TACACS+/RBAC
    has_dcn = bool(re.search(r"oob-dcn|mgmt-vrf|tacacs|ssh-v2|tls\s+1\.[23]|rbac", low))
    if has_dcn:
        checks.append({"control": "oob_dcn_mgmt_rbac", "status": "pass", "detail": "OOB DCN management plane with encrypted SSH/TLS & TACACS+ RBAC"})
    else:
        score -= 15
        checks.append({"control": "oob_dcn_mgmt_rbac", "status": "fail", "detail": "No OOB DCN management isolation or TACACS+ RBAC detected"})
        recs.append("Isolate optical transponder management onto an OOB DCN VRF with TLS 1.2+/SSHv2 and TACACS+ RBAC.")

    # 6. Optical Alarm & Rekey SIEM Telemetry
    has_siem = bool(re.search(r"syslog|siem|snmpv3|gnmi|netconf-notif", low))
    if has_siem:
        checks.append({"control": "optical_siem_telemetry", "status": "pass", "detail": "Optical power, fiber-tap, and rekey telemetry forwarded to SIEM"})
    else:
        score -= 10
        checks.append({"control": "optical_siem_telemetry", "status": "fail", "detail": "No SIEM/syslog/SNMPv3 optical telemetry detected"})
        recs.append("Forward OTDR fiber-tap alarms, encryption key-rotation events, and optical LOS alerts to central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "optical_l1_score": score,
        "optical_l1_grade": _grade(score),
        "csfc_optical_ready": score >= 80 and not has_clear,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_optical_dwdm_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Optical DWDM / OTN Layer-1 Transport Security Audit (NIST SC-8 / NSA CSfC)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Optical L1 Security Score:** **{res['optical_l1_score']} / 100 ({res['optical_l1_grade']})**",
        f"- **NSA CSfC / NIST SC-8 Ready:** `{'YES' if res['csfc_optical_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/optical-dwdm-layer1/audit")
async def api_optical_dwdm_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_optical_dwdm_layer1(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/optical-dwdm-layer1/audit.md")
async def ui_optical_dwdm_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_optical_dwdm_layer1(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Optical DWDM Layer-1 Security Audit ({res['optical_l1_score']}/100)")
    return Response(
        render_optical_dwdm_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-optical-dwdm-l1-audit.md"'},
    )
