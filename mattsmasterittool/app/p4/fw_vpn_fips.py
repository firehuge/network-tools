"""Multi-Vendor IPsec / IKEv2 VPN & FIPS 140-3 Cryptography Auditor.

Audits IPsec/IKE VPN tunnel and crypto-profile configurations across PAN-OS, FortiGate,
Cisco IOS-XE, Juniper Junos, pfSense, VyOS, and MikroTik against NIST SP 800-77 Rev 1
(Guide to IPsec VPNs) and FIPS 140-3 / CNSA cryptography guidance.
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

COLS_VPN_FIPS = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("profiles_checked", "Number of crypto/VPN blocks or config parsed", "int"),
    ("fips_score", "NIST SP 800-77 Rev 1 / FIPS 140-3 VPN score (0-100)", "int"),
    ("fips_grade", "VPN cryptography letter grade (A-F)"),
    ("fips_140_3_ready", "Whether VPN cryptography meets FIPS 140-3 / NIST SP 800-77 baseline", "bool"),
    ("findings", "Weak protocol, cipher, hash, DH group, or PFS findings", "list"),
    ("recommendations", "Prioritized FIPS 140-3 / IKEv2 upgrade actions", "list"),
    ("generated_at", "UTC ISO timestamp of audit"),
)

_WEAK_CHECKS: tuple[tuple[str, str, str, int, str, str], ...] = (
    ("ikev1_deprecated", r"\b(?:ikev1|ike-version\s+1|set\s+ike-version\s+1|version\s+1\b|crypto\s+isakmp\s+policy)\b", "high", 20, "IKEv1 is deprecated under NIST SP 800-77 Rev 1", "Migrate phase-1 negotiation to IKEv2."),
    ("weak_cipher_des", r"\b(?:3des|des-cbc|\bdes\b|rc4|blowfish|cast128|null-enc|encryption\s+null)\b", "critical", 30, "Legacy/broken symmetric cipher (DES/3DES/RC4/NULL) detected", "Replace with AES-256-GCM (or AES-256-CBC with SHA-384 if hardware lacks GCM)."),
    ("weak_hash_md5_sha1", r"\b(?:md5|hmac-md5|sha1\b|sha-1\b|hmac-sha1|sha\s+1\b)\b", "high", 20, "Deprecated integrity hash (MD5/SHA-1) detected", "Upgrade integrity/PRF to SHA-256, SHA-384, or SHA-512."),
    ("weak_dh_group", r"\b(?:dh-group\s*(?:1|2|5)\b|group\s*(?:1|2|5)\b|dhgrp\s+(?:1|2|5)\b|dh-group\s+group(?:1|2|5)\b|modp768|modp1024|modp1536)\b", "high", 20, "Weak Diffie-Hellman group (DH 1/2/5 / <=1536-bit MODP) detected", "Upgrade key exchange to ECDH Group 19 (P-256), Group 20 (P-384), or Group 21 (P-521)."),
    ("pfs_disabled", r"\b(?:set\s+pfs\s+disable|pfs\s+disable|no-pfs|pfs\s+no|perfect-forward-secrecy\s+none)\b", "medium", 12, "Perfect Forward Secrecy (PFS) is disabled on Phase 2 SA", "Enable Phase 2 PFS with DH Group 19 or Group 20."),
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
    if "ike-crypto-profiles" in low or "ipsec-crypto-profiles" in low:
        return "panos"
    if "config vpn ipsec phase1" in low or "set dhgrp" in low:
        return "fortigate"
    if "crypto ikev2" in low or "crypto isakmp" in low:
        return "iosxe"
    if "security ike proposal" in low or "security ipsec proposal" in low:
        return "junos"
    if "set vpn ipsec" in low:
        return "vyos"
    if "/ip ipsec" in low:
        return "mikrotik"
    if "<ipsec>" in low or "<phase1>" in low:
        return "pfsense"
    return "generic"


def audit_vpn_fips(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit IPsec/IKE VPN configuration text against NIST SP 800-77 Rev 1 & FIPS 140-3."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty VPN/IPsec configuration text")
    v_used = _detect_vendor(text, vendor)
    findings: list[dict[str, Any]] = []
    recs: list[str] = []
    penalty = 0

    for fid, pat, sev, pen, summary, rec in _WEAK_CHECKS:
        matches = re.findall(pat, text, flags=re.IGNORECASE)
        if matches:
            sample = ", ".join(sorted({str(m).strip() for m in matches})[:4])
            penalty += pen
            findings.append(
                {
                    "finding_id": fid,
                    "severity": sev,
                    "standard": "NIST SP 800-77 Rev 1 / FIPS 140-3",
                    "summary": summary,
                    "matched_tokens": sample,
                    "remediation": rec,
                }
            )
            recs.append(rec)

    has_strong_aes = bool(re.search(r"\b(?:aes-?256-?gcm|aes256gcm|aes-?256|aes256)\b", text, flags=re.IGNORECASE))
    if not has_strong_aes:
        penalty += 10
        findings.append(
            {
                "finding_id": "missing_aes256",
                "severity": "medium",
                "standard": "NIST SP 800-77 Rev 1 / FIPS 140-3",
                "summary": "No AES-256 / AES-256-GCM cipher suite observed in VPN profile",
                "matched_tokens": "",
                "remediation": "Standardize Phase 1 and Phase 2 proposals on AES-256-GCM.",
            }
        )
        recs.append("Standardize Phase 1 and Phase 2 proposals on AES-256-GCM.")

    score = max(0, 100 - min(100, penalty))
    crit_or_high = sum(1 for f in findings if f["severity"] in ("critical", "high"))
    return {
        "vendor": v_used,
        "profiles_checked": max(1, len(re.findall(r"\b(?:phase1|phase2|proposal|profile|policy|peer)\b", text, flags=re.IGNORECASE))),
        "fips_score": score,
        "fips_grade": _grade(score),
        "fips_140_3_ready": score >= 85 and crit_or_high == 0,
        "findings": findings,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_vpn_fips_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NIST SP 800-77 Rev 1 & FIPS 140-3 IPsec/IKEv2 VPN Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Profiles Checked:** `{res['profiles_checked']}`",
        f"- **FIPS 140-3 VPN Score:** **{res['fips_score']} / 100 ({res['fips_grade']})**",
        f"- **FIPS 140-3 Ready:** `{'YES' if res['fips_140_3_ready'] else 'NO'}`",
        "",
    ]
    if res.get("findings"):
        lines.extend(["## Cryptography Findings", "", "| Severity | Check | Summary | Matched | Remediation |", "| --- | --- | --- | --- | --- |"])
        for f in res["findings"]:
            lines.append(f"| {str(f['severity']).upper()} | `{f['finding_id']}` | {f['summary']} | `{f['matched_tokens']}` | {f['remediation']} |")
    else:
        lines.append("All checked IPsec/IKEv2 proposals meet NIST SP 800-77 Rev 1 & FIPS 140-3 baseline criteria.")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/vpn-fips/audit")
async def api_network_vpn_fips_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_vpn_fips(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/vpn-fips/audit.md")
async def ui_network_vpn_fips_md(request: Request, u=Depends(user)):
    form = await request.form()
    cfg = str(form.get("config_text") or "")
    vendor = str(form.get("vendor") or "")
    res = audit_vpn_fips(cfg, vendor=vendor)
    audit(u, f"Exported NIST SP 800-77 / FIPS 140-3 VPN audit ({res['vendor']}, score {res['fips_score']})")
    return Response(
        render_vpn_fips_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-vpn-fips-audit.md"'},
    )
