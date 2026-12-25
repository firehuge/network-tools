"""Model-Driven Streaming Telemetry (gNMI / gRPC) & NETCONF/RESTCONF Security Auditor.

Audits multi-vendor network programmability and streaming telemetry configurations
(Cisco IOS-XE/XR MDT & NETCONF-YANG, Arista Octa/gNMI, Juniper JTI/gNMI, Nokia SR Linux,
SONiC gNMI) against RFC 6242 (NETCONF over SSH), RFC 8040 (RESTCONF), RFC 8341 (NACM),
OpenConfig gNMI TLS guidelines, and NIST SP 800-53 (SC-8, AC-3, CM-7).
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

COLS_GNMI_TELEMETRY = (
    ("score", "0-100 gNMI / NETCONF / RESTCONF Telemetry Security posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("telemetry_hardened", "Whether gNMI/NETCONF/RESTCONF meets RFC 6242/8040/8341 & NIST SC-8", "bool"),
    ("vendor_detected", "Detected network OS / telemetry vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_iosxe_xr", re.compile(r"\b(telemetry\s+ietf\s+subscription|netconf-yang|restconf|grpc\s+port)\b", re.I)),
    ("arista_eos", re.compile(r"\b(management\s+api\s+gnmi|transport\s+grpc|ssl\s+profile)\b", re.I)),
    ("juniper_junos", re.compile(r"\b(extension-service\s+request-response\s+grpc|jti|set\s+system\s+services\s+netconf)\b", re.I)),
    ("nokia_srl", re.compile(r"\b(gnmi-server|tls-profile|system\s+grpc-server)\b", re.I)),
    ("sonic_openconfig", re.compile(r"\b(openconfig|gnmi_port|telemetry_client|dial-out)\b", re.I)),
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


def audit_gnmi_netconf_telemetry(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit gNMI, gRPC, NETCONF, and RESTCONF telemetry security posture."""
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

    # 1. Plaintext gRPC / gNMI or HTTP RESTCONF transport
    if re.search(r"\b(no-tls|grpc\s+clear-text|clear-text|tls\s+disable|insecure-grpc|protocol\s+grpc-tcp|http\s+restconf)\b", text, re.I):
        _add(
            "GNMI-001",
            "critical",
            "Plaintext gNMI/gRPC or unencrypted HTTP RESTCONF transport enabled",
            "RFC 8040 / NIST SC-8",
            "Enforce TLS 1.2/1.3 (grpc-tls) on all gNMI dial-in/dial-out sessions and HTTPS-only RESTCONF.",
        )

    # 2. Missing mTLS client certificate authentication for gNMI / RESTCONF
    has_mtls = bool(re.search(r"\b(client-auth|mtls|mutual-tls|verify-client|trustpoint|client-ca|ssl\s+profile\s+\S+.*client|x509-cert)\b", text, re.I))
    if not has_mtls:
        _add(
            "GNMI-002",
            "high",
            "gNMI/RESTCONF server lacks mutual TLS (mTLS) client certificate authentication",
            "OpenConfig gNMI / NIST IA-3",
            "Require mTLS client certificates pinned to an enterprise CA for all telemetry collectors and API clients.",
        )

    # 3. Unscoped wildcard listener exposure on gNMI / NETCONF / RESTCONF
    if re.search(r"(?:listen|bind|permit|source-address)\s+(?:any|0\.0\.0\.0(?:/0)?|::/0|\*)", text, re.I):
        _add(
            "GNMI-003",
            "critical",
            "gNMI/NETCONF/RESTCONF service bound or permitted from wildcard any-source address",
            "NIST SC-7 / CM-7",
            "Bind telemetry and NETCONF listeners to a dedicated management VRF and restrict access to collector IPs.",
        )

    # 4. Missing management VRF / dedicated source-interface isolation
    has_vrf = bool(re.search(r"\b(vrf\s+\S+|source-vrf|mgmt-vrf|management-vrf|oob-vrf|routing-instance\s+mgmt)\b", text, re.I))
    if not has_vrf:
        _add(
            "GNMI-004",
            "medium",
            "Streaming telemetry or NETCONF lacks dedicated management VRF isolation",
            "NIST SC-7 / AC-4",
            "Bind gNMI, NETCONF, and RESTCONF services to an out-of-band management VRF.",
        )

    # 5. Weak SSH crypto on NETCONF (port 830) or legacy TLS (<1.2)
    if re.search(r"\b(ssh-rsa\b|diffie-hellman-group1-sha1|hmac-sha1\b|aes128-cbc|3des-cbc|tls\s+1\.[01]|sslv3)\b", text, re.I):
        _add(
            "GNMI-005",
            "high",
            "Weak SSH cipher/KEX/HMAC or legacy TLS (<1.2) permitted on NETCONF/gNMI transport",
            "RFC 6242 / NIST SP 800-52r2",
            "Restrict NETCONF SSH to AES-GCM/ChaCha20 + SHA-256/512 KEX and gNMI/RESTCONF to TLS 1.2/1.3 AEAD ciphers.",
        )

    # 6. Missing RFC 8341 NACM / read-only RBAC for telemetry collectors
    has_nacm = bool(re.search(r"\b(nacm|read-only|telemetry-role|rbac|authorization-profile|privilege\s+1\b|netconf-nacm|grpc-rbac)\b", text, re.I))
    if not has_nacm:
        _add(
            "GNMI-006",
            "high",
            "No RFC 8341 NACM or read-only RBAC scoping configured for telemetry/NETCONF accounts",
            "RFC 8341 / NIST AC-3 & AC-6",
            "Enforce RFC 8341 NACM rules restricting telemetry collectors to read-only YANG operational subtrees.",
        )

    # 7. Missing rate-limiting / max-connections / subscription guardrails (DoS protection)
    has_limits = bool(re.search(r"\b(max-connections|max-clients|rate-limit|max-sessions|session-limit|sample-interval)\b", text, re.I))
    if not has_limits:
        _add(
            "GNMI-007",
            "medium",
            "gNMI/NETCONF lacks max-connections or subscription sample-interval guardrails",
            "NIST SC-5 / CM-7",
            "Configure max concurrent gNMI/NETCONF sessions and minimum sample intervals to prevent control-plane exhaustion.",
        )

    # 8. Missing audit logging of NETCONF/gNMI Set/EditConfig mutations
    has_audit_log = bool(re.search(r"\b(audit-log|accounting|syslog|tacacs-accounting|netconf-log|gnmi-audit)\b", text, re.I))
    if not has_audit_log:
        _add(
            "GNMI-008",
            "low",
            "NETCONF edit-config and gNMI Set mutations lack centralized accounting/audit logging",
            "NIST AU-2 / AU-3",
            "Enable TACACS+/RADIUS accounting and syslog auditing for all NETCONF and gNMI configuration RPCs.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "telemetry_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_gnmi_telemetry_markdown(result: dict[str, Any]) -> str:
    """Render gNMI / NETCONF / RESTCONF Telemetry Security audit as Markdown."""
    lines = [
        "# Model-Driven Streaming Telemetry (gNMI) & NETCONF/RESTCONF Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **Telemetry Hardened:** {'YES' if result['telemetry_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No gNMI/NETCONF/RESTCONF findings detected. Configuration meets RFC 6242/8040/8341 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/gnmi-netconf-telemetry/audit")
async def api_gnmi_telemetry_audit(request: Request):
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
    res = audit_gnmi_netconf_telemetry(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/gnmi-netconf-telemetry/audit.md")
async def ui_gnmi_telemetry_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_gnmi_netconf_telemetry(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported gNMI/NETCONF Telemetry Security Audit ({res['score']}/100)")
    return Response(
        render_gnmi_telemetry_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-gnmi-netconf-telemetry-audit.md"'},
    )
