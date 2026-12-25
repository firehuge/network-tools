"""Private 5G / LTE Enterprise APN, MEC & GTP/PFCP Firewall Security Auditor (NIST SP 1800-33 / CISA 5G).

Audits Palo Alto 5G Security, FortiGate Carrier GTP/PFCP, Juniper SRX 5G, and Private-5G UPF/MEC edges:
- GTP-U / GTP-C & PFCP stateful inspection and anti-spoofing (blocks GTP-in-GTP tunnel encapsulation attacks).
- 5G-AKA / SUCI SIM mutual authentication & IMEI/IMSI device allowlisting (no unauthenticated/null NEA0/NIA0).
- Dedicated Private APN / 5G Network-Slice VRF isolation from corporate and OT networks.
- IPsec / mTLS encryption on N2/N3/N4 UPF-to-MEC & gNodeB backhaul interfaces.
- Signaling storm & rogue-gNodeB rate-limiting / anomaly protection on control plane.
- 5G GTP/PFCP security drop & slice-policy violation telemetry forwarded to SIEM.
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

COLS_PRIVATE_5G_GTP = (
    ("vendor", "Detected or specified 5G security firewall / UPF platform"),
    ("private_5g_score", "NIST SP 1800-33 / CISA 5G Private APN & GTP security score (0-100)", "int"),
    ("private_5g_grade", "Private 5G security letter grade (A-F)"),
    ("cisa_5g_ready", "Whether Private 5G / APN edge meets CISA 5G & 3GPP TS 33.501 baseline", "bool"),
    ("checks", "Per-control GTP/PFCP inspection, SUCI/AKA, slice-VRF & backhaul check outcomes", "list"),
    ("recommendations", "Prioritized Private 5G / MEC firewall hardening actions", "list"),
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
    if any(k in low for k in ("gtp-in-gtp", "set profiles gtp", "pan-os", "paloalto")):
        return "paloalto_5g_ngfw"
    if any(k in low for k in ("config firewall gtp", "pfcp", "fortios", "fortigate")):
        return "fortigate_carrier"
    if any(k in low for k in ("security gtp", "junos", "srx")):
        return "juniper_srx_5g"
    if any(k in low for k in ("upf", "amf", "smf", "gnodeb", "3gpp")):
        return "private_5g_core"
    return "multi_vendor_5g_edge"


def audit_private_5g_gtp_firewall(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Private 5G / LTE APN, MEC & GTP/PFCP firewall configuration against CISA 5G & 3GPP TS 33.501."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. GTP-U / GTP-C & PFCP Stateful Inspection & Anti-Spoofing
    has_gtp_dpi = bool(
        re.search(r"gtp-?in-?gtp.*(drop|deny|block)|gtp.*(inspection|stateful|anti-spoof)|pfcp.*(inspect|validate|strict)", low)
    )
    if has_gtp_dpi:
        checks.append({"control": "gtp_pfcp_stateful_inspection", "status": "pass", "detail": "GTP-U/GTP-C & PFCP stateful inspection and GTP-in-GTP blocking enabled"})
    else:
        score -= 25
        checks.append({"control": "gtp_pfcp_stateful_inspection", "status": "fail", "detail": "No GTP-in-GTP blocking or PFCP stateful inspection detected"})
        recs.append("Enable stateful GTP-U/GTP-C & PFCP inspection and block GTP-in-GTP encapsulation and spoofed TEIDs at the UPF/N6 firewall.")

    # 2. 5G-AKA / SUCI Concealment & Zero Null Cipher (NEA0/NIA0)
    has_aka_suci = bool(re.search(r"5g-aka|suci|eap-aka|nea2|nea3|nia2|nia3|imsi-allowlist|imei-filter", low))
    has_null_cipher = bool(re.search(r"\bnea0\b|\bnia0\b|null-cipher\s+allow", low))
    if has_aka_suci and not has_null_cipher:
        checks.append({"control": "suci_aka_and_no_null_cipher", "status": "pass", "detail": "5G-AKA/SUCI concealment enforced with zero NEA0/NIA0 null ciphers"})
    else:
        score -= 20
        checks.append({"control": "suci_aka_and_no_null_cipher", "status": "fail", "detail": "Missing 5G-AKA/SUCI enforcement or null NEA0/NIA0 cipher permitted"})
        recs.append("Require 5G-AKA/EAP-AKA with SUCI subscriber concealment and disable NEA0/NIA0 null encryption/integrity ciphers.")

    # 3. Private APN / Network-Slice VRF Isolation
    has_slice_vrf = bool(re.search(r"network-slice|s-nssai|private-apn|apn-filter|vrf\s+\S+|zone\s+(5g|mec|iot-slice)", low))
    if has_slice_vrf:
        checks.append({"control": "private_apn_slice_isolation", "status": "pass", "detail": "Private APN / 5G S-NSSAI slice isolated in dedicated VRF/zone"})
    else:
        score -= 15
        checks.append({"control": "private_apn_slice_isolation", "status": "fail", "detail": "No Private APN or 5G network-slice VRF/zone isolation detected"})
        recs.append("Bind each Private APN / S-NSSAI slice to an isolated VRF and default-deny N6 firewall zone.")

    # 4. N2/N3/N4 UPF-to-MEC & gNodeB Backhaul IPsec / mTLS
    has_backhaul_enc = bool(re.search(r"ipsec|ikev2|mtls|tls\s+1\.3|n3-ipsec|backhaul-encrypt", low))
    if has_backhaul_enc:
        checks.append({"control": "backhaul_ipsec_mtls", "status": "pass", "detail": "IPsec / mTLS encryption enforced on gNodeB & UPF-to-MEC backhaul"})
    else:
        score -= 15
        checks.append({"control": "backhaul_ipsec_mtls", "status": "fail", "detail": "No IPsec or mTLS protection detected for N2/N3/N4 backhaul"})
        recs.append("Encrypt N2/N3 gNodeB backhaul with IPsec IKEv2 and enforce mTLS across 5G Service-Based Architecture (SBA) NFs.")

    # 5. Signaling Storm & Rogue-gNodeB Rate-Limiting
    has_rate_limit = bool(re.search(r"rate-limit|signaling-storm|dos-protection|flood-protect|max-tunnels", low))
    if has_rate_limit:
        checks.append({"control": "signaling_storm_rate_limit", "status": "pass", "detail": "GTP/PFCP signaling-storm rate-limiting and tunnel caps configured"})
    else:
        score -= 15
        checks.append({"control": "signaling_storm_rate_limit", "status": "fail", "detail": "No signaling-storm or max-tunnel rate-limiting detected"})
        recs.append("Apply GTP-C/PFCP signaling-storm rate limits and per-gNodeB tunnel caps to prevent AMF/UPF control-plane exhaustion.")

    # 6. 5G GTP/PFCP Drop Telemetry to SIEM
    has_siem = bool(re.search(r"log-setting|syslog|siem|gtp-log|pfcp-log|log-traffic", low))
    if has_siem:
        checks.append({"control": "gtp_pfcp_siem_logging", "status": "pass", "detail": "5G GTP/PFCP inspection and slice-drop logs forwarded to SIEM"})
    else:
        score -= 10
        checks.append({"control": "gtp_pfcp_siem_logging", "status": "fail", "detail": "No 5G GTP/PFCP security logging to SIEM detected"})
        recs.append("Forward GTP-U/GTP-C anomaly drops, TEID spoofing alerts, and slice policy denials to central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "private_5g_score": score,
        "private_5g_grade": _grade(score),
        "cisa_5g_ready": score >= 80 and not has_null_cipher,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_private_5g_gtp_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Private 5G / LTE APN, MEC & GTP/PFCP Firewall Audit (NIST SP 1800-33 / CISA 5G)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Private 5G Security Score:** **{res['private_5g_score']} / 100 ({res['private_5g_grade']})**",
        f"- **CISA 5G / 3GPP TS 33.501 Ready:** `{'YES' if res['cisa_5g_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/private-5g-gtp-firewall/audit")
async def api_private_5g_gtp_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_private_5g_gtp_firewall(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/private-5g-gtp-firewall/audit.md")
async def ui_private_5g_gtp_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_private_5g_gtp_firewall(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Private 5G / GTP Firewall Audit ({res['private_5g_score']}/100)")
    return Response(
        render_private_5g_gtp_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-private-5g-gtp-audit.md"'},
    )
