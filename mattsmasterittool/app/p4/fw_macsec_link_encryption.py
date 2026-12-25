"""IEEE 802.1AE MACsec L2 Link Encryption & MKA Auditor (NIST SC-8 / NSA CSfC).

Audits Cisco IOS-XE/NX-OS, Arista EOS, Juniper Junos, and WAN-edge switches/routers:
- IEEE 802.1AE MACsec with strong GCM-AES-256 / GCM-AES-XPN-256 cipher suites.
- MKA (MACsec Key Agreement) strict `must-secure` enforcement (no `should-secure` fallback).
- Replay-protection window enabled against L2 frame-replay attacks.
- Keychain / CAK rotation lifecycle or 802.1X EAP-TLS dynamic MKA key derivation.
- Full-frame confidentiality (`confidentiality-offset 0`) with zero cleartext offset leak.
- MKA / MACsec session-drop and ICV-error syslog alerting to SIEM.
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

COLS_MACSEC_LINK_ENCRYPTION = (
    ("vendor", "Detected or specified switch / router platform"),
    ("macsec_score", "NIST SC-8 / IEEE 802.1AE MACsec security score (0-100)", "int"),
    ("macsec_grade", "MACsec security letter grade (A-F)"),
    ("csfc_l2_ready", "Whether MACsec link encryption meets NSA CSfC / NIST SC-8 baseline", "bool"),
    ("checks", "Per-control IEEE 802.1AE MACsec & MKA check outcomes", "list"),
    ("recommendations", "Prioritized MACsec & MKA hardening actions", "list"),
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
    if any(k in low for k in ("mka policy", "macsec network-link", "cts manual", "key chain")):
        return "cisco_iosxe_nxos"
    if any(k in low for k in ("mac security", "cipher aes256-gcm")):
        return "arista_eos"
    if any(k in low for k in ("connectivity-association", "security macsec")):
        return "juniper_junos"
    return "generic"


def audit_macsec_link_encryption(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit IEEE 802.1AE MACsec L2 link encryption, MKA, and cipher posture."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty MACsec / MKA switch or router configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    macsec_disabled = bool(re.search(r"\bno\s+macsec\b|\bmacsec\s+disable\b", low))
    strong_cipher = (
        bool(
            re.search(
                r"\b(?:gcm-aes-(?:xpn-)?256|aes256-gcm(?:-xpn)?|macsec-cipher-suite\s+gcm-aes-(?:xpn-)?256)\b",
                low,
            )
        )
        and not macsec_disabled
    )

    should_secure_fallback = bool(re.search(r"\bshould-secure\b|\bfallback\s+cleartext\b", low))
    must_secure = (
        bool(re.search(r"\b(?:must-secure|security-policy\s+must-secure|mka\s+policy)\b", low))
        and not should_secure_fallback
    )

    replay_protection = bool(
        re.search(r"\b(?:replay-protection|replay-protect|window-size)\b", low)
    ) and not bool(re.search(r"\bno\s+replay-protection\b|\breplay-protection\s+off\b", low))

    key_rotation = bool(
        re.search(
            r"\b(?:key-chain|key\s+chain|send-lifetime|accept-lifetime|eap-tls|dot1x\s+pae|sak-rekey)\b",
            low,
        )
    )

    offset_nonzero = bool(re.search(r"\bconfidentiality-offset\s+(?:30|50)\b", low))
    full_frame_enc = (
        bool(re.search(r"\b(?:confidentiality-offset\s+0|encrypt\s+full-frame|include-icv-indicator)\b", low))
        and not offset_nonzero
    )

    macsec_logging = bool(
        re.search(r"\b(?:syslog|siem|logging\s+host|macsec\s+log|mka\s+log)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "macsec_gcm_aes_256_cipher",
            "status": "pass" if strong_cipher else "fail",
            "detail": (
                "IEEE 802.1AE MACsec enforcing GCM-AES-256 / GCM-AES-XPN-256 cipher"
                if strong_cipher
                else "GCM-AES-256 / XPN-256 MACsec cipher missing or MACsec disabled"
            ),
        },
        {
            "check": "mka_must_secure_no_cleartext_fallback",
            "status": "pass" if must_secure else "fail",
            "detail": (
                "MKA security policy enforces strict `must-secure` (no cleartext downgrade)"
                if must_secure
                else "MKA `should-secure` cleartext fallback detected or `must-secure` missing"
            ),
        },
        {
            "check": "l2_replay_protection_enabled",
            "status": "pass" if replay_protection else "fail",
            "detail": (
                "MACsec L2 replay-protection window enabled"
                if replay_protection
                else "MACsec replay-protection missing or disabled"
            ),
        },
        {
            "check": "cak_keychain_rotation_or_eaptls_mka",
            "status": "pass" if key_rotation else "warn",
            "detail": (
                "CAK key-chain lifetime rotation / SAK rekey / 802.1X EAP-TLS MKA configured"
                if key_rotation
                else "Static CAK without key-chain rotation or EAP-TLS MKA detected"
            ),
        },
        {
            "check": "full_frame_confidentiality_offset_zero",
            "status": "pass" if full_frame_enc else "warn",
            "detail": (
                "Full-frame confidentiality (`confidentiality-offset 0`) enforced"
                if full_frame_enc
                else "Non-zero confidentiality offset (30/50 bytes cleartext) or offset-0 not verified"
            ),
        },
        {
            "check": "macsec_mka_events_logged_to_siem",
            "status": "pass" if macsec_logging else "warn",
            "detail": (
                "MACsec / MKA session drops and ICV errors forwarded to SIEM"
                if macsec_logging
                else "MACsec / MKA SIEM syslog forwarding not detected"
            ),
        },
    ]

    weights = {
        "macsec_gcm_aes_256_cipher": (30, "Enable IEEE 802.1AE MACsec with `GCM-AES-256` or `GCM-AES-XPN-256` on all campus/DC/WAN dark-fiber links (NIST SC-8)."),
        "mka_must_secure_no_cleartext_fallback": (25, "Set MKA `security-policy must-secure` and remove `should-secure` to block silent cleartext downgrade attacks."),
        "l2_replay_protection_enabled": (15, "Enable MACsec replay-protection (`replay-protection window-size`) on every encrypted interface."),
        "cak_keychain_rotation_or_eaptls_mka": (10, "Configure overlapping CAK key-chain lifetimes / `sak-rekey` or 802.1X EAP-TLS dynamic MKA."),
        "full_frame_confidentiality_offset_zero": (10, "Use `confidentiality-offset 0` so the full Ethernet payload is encrypted end-to-end."),
        "macsec_mka_events_logged_to_siem": (10, "Forward MACsec ICV mismatch and MKA session-drop syslogs to SIEM to detect fiber-tap attempts."),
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
        "macsec_score": score,
        "macsec_grade": _grade(score),
        "csfc_l2_ready": strong_cipher and must_secure and replay_protection and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_macsec_link_encryption_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# IEEE 802.1AE MACsec L2 Link Encryption & MKA Audit (NIST SC-8 / NSA CSfC)",
        "",
        f"- **Platform:** `{res['vendor']}` | **MACsec Score:** **{res['macsec_score']} / 100 ({res['macsec_grade']})**",
        f"- **NSA CSfC / NIST SC-8 Ready:** `{'YES' if res['csfc_l2_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/macsec-link-encryption/audit")
async def api_network_macsec_link_encryption_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_macsec_link_encryption(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/macsec-link-encryption/audit.md")
async def ui_network_macsec_link_encryption_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_macsec_link_encryption(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported MACsec L2 encryption audit ({res['vendor']}, {res['macsec_score']}/100)")
    return Response(
        render_macsec_link_encryption_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-macsec-link-encryption-audit.md"'},
    )
