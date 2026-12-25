"""WebRTC TURN/STUN & Real-Time Media-Relay Perimeter Security Auditor.

Audits coturn, Cisco Expressway, Ribbon SBC, and WebRTC media-relay configurations
against RFC 8489 (STUN), RFC 8656 (TURN), and NIST SP 800-53 (SC-7, SC-8, SC-5).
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

COLS_WEBRTC_TURN = (
    ("score", "0-100 WebRTC TURN/STUN Media-Relay Perimeter Security score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("turn_hardened", "Whether TURN/STUN relay meets RFC 8656 & NIST SC-7/SC-8 baseline", "bool"),
    ("vendor_detected", "Detected TURN/STUN or UC media-relay platform"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("coturn", re.compile(r"\b(coturn|turnserver|use-auth-secret|denied-peer-ip|tls-listening-port)\b", re.I)),
    ("cisco_expressway", re.compile(r"\b(expressway-e|turn-relay|traversal-zone|mra)\b", re.I)),
    ("ribbon_sbc", re.compile(r"\b(ribbon|sonus|webrtc-gateway|dtls-srtp)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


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


def audit_webrtc_turn_media_perimeter(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit WebRTC TURN/STUN media-relay configs for open-relay SSRF, TLS, and quotas."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Open / unauthenticated TURN relay (no-auth / open relay abuse)
    if re.search(r"\b(no-auth\b|open-relay|allow-loopback-peers|no-tls\b|no-dtls\b)\b", text, re.I):
        _add(
            "TURN-001",
            "critical",
            "TURN server permits unauthenticated open relay, loopback peers, or disables TLS/DTLS",
            "RFC 8656 / NIST SC-7",
            "Disable no-auth and allow-loopback-peers; require time-limited HMAC REST credentials over TURNS (TLS/DTLS).",
        )

    # 2. Missing denied-peer-ip SSRF blocks for internal/RFC1918/metadata ranges
    has_peer_deny = bool(re.search(r"\b(denied-peer-ip|no-multicast-peers|block-rfc1918|peer-acl-deny)\b", text, re.I))
    if not has_peer_deny:
        _add(
            "TURN-002",
            "critical",
            "TURN relay lacks denied-peer-ip blocks for internal RFC1918, loopback, and cloud-metadata IPs (SSRF risk)",
            "RFC 8656 / NIST SC-7",
            "Configure denied-peer-ip for 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, link-local metadata, and private ranges.",
        )

    # 3. Missing TURNS (TLS 1.2/1.3) & DTLS-SRTP media encryption
    has_turns = bool(re.search(r"\b(tls-listening-port|turns|dtls-srtp|cipher-list|no-tlsv1\b|no-tlsv1_1)\b", text, re.I))
    if not has_turns:
        _add(
            "TURN-003",
            "high",
            "WebRTC TURN/STUN relay lacks TURNS TLS 1.2/1.3 or DTLS-SRTP media encryption",
            "NIST SP 800-52r2 / SC-8",
            "Enforce TURNS on TCP/5349 or 443 with TLS 1.2/1.3 and require DTLS-SRTP for all media streams.",
        )

    # 4. Missing ephemeral HMAC credential auth (use-auth-secret / static-auth-secret)
    has_hmac = bool(re.search(r"\b(use-auth-secret|static-auth-secret|lt-cred-mech|ephemeral-token)\b", text, re.I))
    if not has_hmac:
        _add(
            "TURN-004",
            "high",
            "TURN server lacks ephemeral HMAC REST credentials (use-auth-secret)",
            "RFC 8656 / NIST IA-2",
            "Use short-lived HMAC-SHA1/SHA256 TURN REST credentials rotated via your signaling server.",
        )

    # 5. Missing bandwidth and per-user allocation quotas (relay DoS protection)
    has_quota = bool(re.search(r"\b(user-quota|total-quota|max-bps|bps-capacity|stale-nonce)\b", text, re.I))
    if not has_quota:
        _add(
            "TURN-005",
            "medium",
            "TURN relay lacks per-user allocation quotas, bandwidth caps (max-bps), or stale-nonce protection",
            "NIST SC-5",
            "Set user-quota, total-quota, max-bps, and stale-nonce to prevent relay bandwidth exhaustion.",
        )

    # 6. Missing TURN allocation & denied-peer SIEM logging
    has_log = bool(re.search(r"\b(syslog|siem|log-file|audit-log)\b", text, re.I))
    if not has_log:
        _add(
            "TURN-006",
            "low",
            "TURN allocation and denied-peer SSRF attempts lack centralized SIEM logging",
            "NIST AU-2 / SI-4",
            "Forward coturn/SBC syslog events to SIEM to detect SSRF probing and credential abuse.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "turn_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_webrtc_turn_markdown(result: dict[str, Any]) -> str:
    """Render WebRTC TURN/STUN Media-Relay Perimeter Security audit as Markdown."""
    lines = [
        "# WebRTC TURN/STUN & Real-Time Media-Relay Perimeter Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **TURN/STUN Hardened:** {'YES' if result['turn_hardened'] else 'NO'}",
        f"- **Platform Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No TURN/STUN media-relay findings detected. Meets RFC 8656 & NIST SC-7/SC-8 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/webrtc-turn-media-perimeter/audit")
async def api_webrtc_turn_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_webrtc_turn_media_perimeter(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/webrtc-turn-media-perimeter/audit.md")
async def ui_webrtc_turn_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_webrtc_turn_media_perimeter(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported WebRTC TURN/STUN Media-Relay Audit ({res['score']}/100)")
    return Response(
        render_webrtc_turn_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-webrtc-turn-media-perimeter-audit.md"'},
    )
