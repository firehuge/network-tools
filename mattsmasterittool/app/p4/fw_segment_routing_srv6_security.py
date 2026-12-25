"""Segment Routing (SR-MPLS / SRv6) & Path Computation Element (PCE) Security Auditor.

Audits multi-vendor Segment Routing and PCEP configurations (Cisco IOS-XR/XE SR-MPLS/SRv6,
Juniper Junos SPRING/SRv6, Arista EOS SR-TE, FRR/SONiC SRv6) against RFC 8402, RFC 8754
(SRv6 SRH & HMAC TLV), RFC 8253 (PCEPS over TLS), and NIST SP 800-53 (SC-7, SC-8, AC-4).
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

COLS_SEGMENT_ROUTING = (
    ("score", "0-100 Segment Routing (SR-MPLS / SRv6) & PCE Security posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("srv6_hardened", "Whether SR-MPLS/SRv6 & PCE meets RFC 8754/8253 & NIST SC-7 baseline", "bool"),
    ("vendor_detected", "Detected routing OS / Segment Routing vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_iosxr", re.compile(r"\b(segment-routing|traffic-eng|srv6\s+locators|pcc\s+source-address)\b", re.I)),
    ("juniper_junos", re.compile(r"\b(source-packet-routing|set\s+protocols\s+pcep|srv6\s+locator)\b", re.I)),
    ("arista_eos", re.compile(r"\b(router\s+traffic-engineering|segment-routing\s+traffic-engineering)\b", re.I)),
    ("frr_sonic", re.compile(r"\b(segment-routing\s+srv6|seg6local|pce-config)\b", re.I)),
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


def audit_segment_routing_srv6(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit SR-MPLS, SRv6, and PCEP security controls."""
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

    # 1. Missing SRv6 / SR-MPLS trust-domain ingress SID boundary filtering (RFC 8754 Sec 5.1)
    has_sid_filter = bool(re.search(r"\b(sid-filter|srv6-ingress-acl|drop-external-sid|locator-acl|edge-sid-filter|ipv6\s+access-list.*srv6|prefix-list.*sid)\b", text, re.I))
    if not has_sid_filter:
        _add(
            "SRV6-001",
            "critical",
            "Missing SRv6/SR-MPLS trust-domain boundary ACL filtering external packets targeting internal SID locators",
            "RFC 8754 / NIST SC-7",
            "Apply ingress ACLs at all domain edge interfaces dropping external packets destined to internal SRv6 locator prefixes.",
        )

    # 2. Missing SRH HMAC TLV verification or SRH drop-on-untrusted-edge (RFC 8754 Sec 2.1.2)
    has_srh_hmac = bool(re.search(r"\b(srh-hmac|hmac-tlv|srh-verify|drop-srh-untrusted|hmac-key-id)\b", text, re.I))
    if not has_srh_hmac:
        _add(
            "SRV6-002",
            "high",
            "No SRv6 Routing Header (SRH) HMAC TLV validation or untrusted-edge SRH drop policy configured",
            "RFC 8754 / NIST SC-8",
            "Enable SRH HMAC TLV authentication for cross-domain traffic and drop SRH packets arriving on untrusted external links.",
        )

    # 3. Unencrypted / unauthenticated PCEP (PCEPS RFC 8253 TLS or TCP-AO required)
    has_pcep_sec = bool(re.search(r"\b(pceps|pcep\s+tls|tls-profile|tcp-ao|keychain|authentication\s+keychain|md5-key)\b", text, re.I))
    pcep_plain = bool(re.search(r"\b(pcep\s+no-tls|pcep\s+insecure|no\s+pcep\s+authentication|clear-text\s+pcep)\b", text, re.I))
    if pcep_plain or not has_pcep_sec:
        _add(
            "SRV6-003",
            "critical",
            "PCEP path-computation control channel lacks PCEPS TLS (RFC 8253) or TCP-AO/keychain authentication",
            "RFC 8253 / NIST SC-8 & IA-3",
            "Secure all PCC-to-PCE sessions with PCEPS over TLS 1.2/1.3 (mTLS) or TCP-AO with rotating keychains.",
        )

    # 4. Missing IGP / BGP-LS routing authentication for SRGB/SID distribution
    has_igp_auth = bool(re.search(r"\b(bgp-ls.*(keychain|tcp-ao|password)|isis.*authentication|ospf.*authentication|hmac-sha-256)\b", text, re.I))
    if not has_igp_auth:
        _add(
            "SRV6-004",
            "high",
            "IGP/BGP-LS distribution of SRGB and SID advertisements lacks cryptographic authentication",
            "RFC 8402 / NIST SC-8",
            "Enable HMAC-SHA-256 authentication on IS-IS/OSPFv3 and TCP-AO on BGP-LS sessions carrying Segment Routing topology.",
        )

    # 5. Missing explicit SRGB / SRLB collision & prefix-SID bounds checking
    has_srgb = bool(re.search(r"\b(global-block|srgb|srlb|local-block|locator\s+\S+\s+prefix)\b", text, re.I))
    if not has_srgb:
        _add(
            "SRV6-005",
            "medium",
            "No explicit SRGB/SRLB label range or deterministic SRv6 locator prefix allocation defined",
            "RFC 8402 / NIST CM-2",
            "Configure deterministic SRGB/SRLB blocks and dedicated SRv6 locator prefixes to prevent label/SID collision.",
        )

    # 6. Missing uRPF anti-spoofing on Segment Routing edge interfaces
    has_urpf = bool(re.search(r"\b(urpf|verify\s+unicast\s+source\s+reachable-via|rpf-check)\b", text, re.I))
    if not has_urpf:
        _add(
            "SRV6-006",
            "medium",
            "Segment Routing edge interfaces lack uRPF anti-spoofing verification",
            "RFC 8754 / NIST SC-7",
            "Enable strict or feasible-path uRPF on edge interfaces to block spoofed source packets entering SR tunnels.",
        )

    # 7. Missing SR-TE / PCEP path change telemetry & syslog auditing
    has_audit = bool(re.search(r"\b(logging\s+pcep|syslog|sr-te\s+logging|telemetry|audit-log|bmp)\b", text, re.I))
    if not has_audit:
        _add(
            "SRV6-007",
            "low",
            "SR-TE policy and PCEP path-delegation changes lack centralized syslog/telemetry auditing",
            "NIST AU-2 / SI-4",
            "Enable PCEP/SR-TE event logging and streaming telemetry to SIEM/NDR for unauthorized path-steering detection.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "srv6_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_segment_routing_markdown(result: dict[str, Any]) -> str:
    """Render Segment Routing (SR-MPLS / SRv6) & PCE Security audit as Markdown."""
    lines = [
        "# Segment Routing (SR-MPLS / SRv6) & PCE Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **SRv6/SR-MPLS Hardened:** {'YES' if result['srv6_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No Segment Routing or PCEP security findings detected. Configuration meets RFC 8754/8253 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/segment-routing-srv6/audit")
async def api_segment_routing_audit(request: Request):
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
    res = audit_segment_routing_srv6(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/segment-routing-srv6/audit.md")
async def ui_segment_routing_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_segment_routing_srv6(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Segment Routing (SR-MPLS / SRv6) Security Audit ({res['score']}/100)")
    return Response(
        render_segment_routing_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-segment-routing-srv6-audit.md"'},
    )
