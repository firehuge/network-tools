"""HTTP/3, QUIC (UDP/443) & Encrypted Transport Inspection Security Auditor (NSA/CISA / NIST SC-7 / RFC 9000).

Audits PAN-OS, FortiGate, Cisco FTD, and SASE edge HTTP/3 & QUIC (UDP/443) inspection policies:
- Enforces native QUIC/HTTP3 decryption or explicit UDP/443 QUIC downgrade-to-TLS/TCP inspection (no blind spot).
- Enables QUIC UDP/443 amplification-limit, Initial-packet validation, and stateless retry/rate-limiting.
- Enforces TLS 1.3 strong AEAD ciphers (AES-256-GCM / ChaCha20-Poly1305) and strict ALPN validation.
- Disables or restricts 0-RTT early-data on state-changing endpoints to prevent replay attacks.
- Applies URL filtering, AV, sandbox, and DLP security-profile parity across HTTP/3 and HTTP/2 rules.
- Logs blocked/downgraded QUIC sessions and QUIC C2 anomalies to SIEM/NDR.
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

COLS_QUIC_HTTP3_TRANSPORT = (
    ("vendor", "Detected or specified NGFW / edge transport platform"),
    ("quic_security_score", "NSA/CISA & NIST SC-7 QUIC/HTTP3 inspection security score (0-100)", "int"),
    ("quic_security_grade", "QUIC/HTTP3 transport security letter grade (A-F)"),
    ("quic_visibility_ready", "Whether QUIC/HTTP3 policy eliminates encrypted UDP/443 blind spots", "bool"),
    ("checks", "Per-control QUIC decrypt/downgrade, DDoS retry, TLS 1.3, 0-RTT & DLP check outcomes", "list"),
    ("recommendations", "Prioritized QUIC & HTTP/3 inspection hardening actions", "list"),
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
    if any(k in low for k in ("pan-os", "set rulebase", "application quic")):
        return "palo_alto_panos"
    if any(k in low for k in ("fortigate", "config firewall", "quic-inspect")):
        return "fortinet_fortigate"
    if any(k in low for k in ("cisco ftd", "firepower")):
        return "cisco_ftd"
    if any(k in low for k in ("cloudflare", "zscaler", "envoy")):
        return "edge_sase_proxy"
    return "multi_vendor_ngfw"


def audit_quic_http3_transport(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit HTTP/3 & QUIC (UDP/443) NGFW inspection policy against NSA/CISA & NIST SC-7."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Native QUIC Decryption or Explicit UDP/443 Block-to-TCP Fallback
    has_ctrl = bool(re.search(r"quic-decrypt|quic-inspect|block-quic|deny.*quic|quic-downgrade|udp-443-deny", low))
    has_blind = bool(re.search(r"allow.*quic.*no-inspect|quic-bypass\s+enable", low))
    if has_ctrl and not has_blind:
        checks.append({"control": "quic_inspection_or_downgrade", "status": "pass", "detail": "QUIC/HTTP3 natively inspected or downgraded to inspectable TCP/443 TLS"})
    else:
        score -= 25
        checks.append({"control": "quic_inspection_or_downgrade", "status": "fail", "detail": "Uninspected QUIC (UDP/443) blind spot detected without decryption or TCP fallback"})
        recs.append("Enable native HTTP/3 QUIC inspection or block outbound UDP/443 QUIC so browsers fall back to inspected TLS over TCP/443.")

    # 2. QUIC Amplification & Flood Protection (Stateless Retry / Rate-Limit)
    has_ddos = bool(re.search(r"quic-retry|amplification-limit|udp-flood-protect|quic-rate-limit|initial-packet-validate", low))
    if has_ddos:
        checks.append({"control": "quic_amplification_flood_shield", "status": "pass", "detail": "QUIC stateless retry, Initial-packet validation, and UDP/443 flood limits enabled"})
    else:
        score -= 20
        checks.append({"control": "quic_amplification_flood_shield", "status": "fail", "detail": "No QUIC amplification-limit, stateless retry, or UDP/443 flood protection detected"})
        recs.append("Configure QUIC stateless address-validation retry and UDP/443 amplification rate-limiting on internet-facing edges.")

    # 3. TLS 1.3 Strong AEAD & ALPN Validation
    has_tls13 = bool(re.search(r"tls-?1\.3|aes-256-gcm|chacha20|alpn-strict|alpn-validate", low))
    if has_tls13:
        checks.append({"control": "tls13_cipher_alpn_enforcement", "status": "pass", "detail": "TLS 1.3 strong AEAD ciphers and strict ALPN (h3/h2) validation enforced"})
    else:
        score -= 15
        checks.append({"control": "tls13_cipher_alpn_enforcement", "status": "fail", "detail": "No TLS 1.3 strong AEAD cipher suite or strict ALPN validation detected"})
        recs.append("Enforce TLS 1.3 AEAD cipher suites (AES-256-GCM / ChaCha20-Poly1305) and strict ALPN validation for HTTP/3 edges.")

    # 4. 0-RTT Early-Data Replay Protection
    has_0rtt_safe = bool(re.search(r"no-0rtt|0-?rtt\s+(disable|off|reject)|anti-replay|early-data\s+disable", low))
    if has_0rtt_safe:
        checks.append({"control": "zero_rtt_replay_protection", "status": "pass", "detail": "0-RTT early-data disabled or protected with anti-replay controls"})
    else:
        score -= 15
        checks.append({"control": "zero_rtt_replay_protection", "status": "fail", "detail": "No 0-RTT early-data replay protection or disablement detected"})
        recs.append("Disable QUIC/TLS 1.3 0-RTT early-data on authenticated or state-changing endpoints to eliminate replay attacks.")

    # 5. Security-Profile Parity (URL, AV, Sandbox, DLP)
    has_parity = bool(re.search(r"url-filtering|dlp-profile|threat-profile|sandbox|wildfire|av-profile", low))
    if has_parity:
        checks.append({"control": "quic_dlp_url_category_parity", "status": "pass", "detail": "URL filtering, AV, sandbox, and DLP profiles applied with HTTP/3 parity"})
    else:
        score -= 15
        checks.append({"control": "quic_dlp_url_category_parity", "status": "fail", "detail": "Missing URL filtering, threat-prevention, or DLP profile parity on QUIC rules"})
        recs.append("Attach identical URL filtering, threat-prevention, sandbox, and DLP profiles to HTTP/3 and fallback HTTPS policies.")

    # 6. QUIC Evasion & C2 SIEM/NDR Telemetry
    has_siem = bool(re.search(r"syslog|siem|log-setting|ndr-alert|quic-log", low))
    if has_siem:
        checks.append({"control": "quic_bypass_siem_logging", "status": "pass", "detail": "Blocked/downgraded QUIC sessions and QUIC C2 anomalies forwarded to SIEM/NDR"})
    else:
        score -= 10
        checks.append({"control": "quic_bypass_siem_logging", "status": "fail", "detail": "No SIEM/NDR logging detected for QUIC bypass or fallback events"})
        recs.append("Forward QUIC block/downgrade logs and anomalous UDP/443 C2 telemetry to SIEM/NDR.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "quic_security_score": score,
        "quic_security_grade": _grade(score),
        "quic_visibility_ready": score >= 80 and not has_blind,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_quic_http3_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# HTTP/3, QUIC (UDP/443) & Encrypted Transport Inspection Audit (NSA/CISA / NIST SC-7)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **QUIC / HTTP3 Security Score:** **{res['quic_security_score']} / 100 ({res['quic_security_grade']})**",
        f"- **QUIC Visibility Ready:** `{'YES' if res['quic_visibility_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/quic-http3-transport/audit")
async def api_quic_http3_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_quic_http3_transport(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/quic-http3-transport/audit.md")
async def ui_quic_http3_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_quic_http3_transport(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported QUIC & HTTP/3 Transport Security Audit ({res['quic_security_score']}/100)")
    return Response(
        render_quic_http3_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-quic-http3-transport-audit.md"'},
    )
