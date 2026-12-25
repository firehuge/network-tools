"""Zero-Touch Provisioning (ZTP / SZTP) & Secure Device Bootstrap Auditor.

Audits multi-vendor network device bootstrap configurations (Cisco PnP/ZTP, Arista ZTP,
Juniper ZTP, Palo Alto Panorama ZTP, FortiZTP, ONIE/SONiC, DHCP Option 66/67/150/43)
against RFC 8572 (Secure Zero Touch Provisioning), IEEE 802.1AR (IDevID/LDevID),
and NIST SP 800-53 (CM-2, CM-3, IA-3, SC-8).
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

COLS_ZTP_BOOTSTRAP = (
    ("score", "0-100 ZTP & Secure Device Bootstrap posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("sztp_ready", "Whether bootstrap meets RFC 8572 SZTP & NIST IA-3 baseline", "bool"),
    ("vendor_detected", "Detected network OS / ZTP vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_iosxe_pnp", re.compile(r"\b(pnp\s+profile|ip\s+http\s+client|guest-shell|call-home)\b", re.I)),
    ("arista_eos", re.compile(r"\b(zerotouch\s+mode|boot-config|arista|cvp)\b", re.I)),
    ("juniper_junos", re.compile(r"\b(auto-image-upgrade|phone-home|junos|commit-confirm)\b", re.I)),
    ("paloalto_panos", re.compile(r"\b(panorama|ztp-service|deviceconfig|bootstrap\.xml)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(fortiztp|fortimanager|central-management|config\s+system)\b", re.I)),
    ("onie_sonic", re.compile(r"\b(onie|sonic|ztp\.json|sztpd)\b", re.I)),
    ("dhcp_ztp", re.compile(r"\b(option\s+(66|67|150|43)|bootfile-name|tftp-server-name)\b", re.I)),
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


def audit_ztp_secure_bootstrap(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit ZTP / SZTP bootstrap configuration text and return structured posture."""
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

    # 1. Unencrypted TFTP or plaintext HTTP bootstrap transport
    if re.search(r"\b(tftp://|http://|option\s+66\b|tftp-server-name|transport\s+http\b|use-tftp)\b", text, re.I):
        _add(
            "ZTP-001",
            "critical",
            "Unencrypted TFTP or HTTP transport used for ZTP bootstrap artifacts",
            "RFC 8572 / NIST SC-8",
            "Replace TFTP/HTTP bootstrap URLs and DHCP Option 66 with HTTPS (TLS 1.3) SZTP bootstrap servers.",
        )

    # 2. Missing TLS / HTTPS server certificate verification or trust anchor
    has_tls = bool(re.search(r"\b(https://|sztp|tls\s+1\.[23]|trustpoint|ca-cert|trust-anchor|ownership-voucher)\b", text, re.I))
    tls_disabled = bool(re.search(r"\b(insecure|no\s+tls-verify|skip-cert-verify|verify-cert\s+false|ssl-verify\s+off|curl\s+-[a-zA-Z]*k)\b", text, re.I))
    if tls_disabled or not has_tls:
        _add(
            "ZTP-002",
            "critical",
            "ZTP bootstrap lacks verified HTTPS/TLS trust anchor or disables certificate validation",
            "RFC 8572 / NIST SC-8 & IA-3",
            "Pin enterprise CA trust anchors on the bootstrap client and enforce strict TLS certificate verification.",
        )

    # 3. Missing Ownership Voucher / signed bootstrap artifact verification
    has_voucher = bool(re.search(r"\b(ownership-voucher|cms-signature|signed-artifact|image-verify|sha256|sha512|signature-check|gpg-verify|pki-verify)\b", text, re.I))
    verify_off = bool(re.search(r"\b(no\s+image-verify|skip-signature|disable-signature-check|allow-unsigned)\b", text, re.I))
    if verify_off or not has_voucher:
        _add(
            "ZTP-003",
            "high",
            "Bootstrap image or configuration lacks cryptographic signature / RFC 8572 ownership voucher verification",
            "RFC 8572 / NIST CM-3 & SI-7",
            "Require signed OS images, SHA-256/SHA-512 manifests, and RFC 8572 CMS ownership vouchers before applying config.",
        )

    # 4. Embedded plaintext credentials or default factory passwords in ZTP script
    if re.search(r"\b(password\s+0\s+\S+|secret\s+0\s+\S+|admin[:/ ]admin|cisco[:/ ]cisco|default-password|plaintext-password|passwd\s*=\s*['\"]?[^\s'\"]+)", text, re.I):
        _add(
            "ZTP-004",
            "critical",
            "Plaintext or default factory credentials embedded in ZTP bootstrap template",
            "NIST IA-5 / CM-6",
            "Remove cleartext passwords from ZTP scripts; inject ephemeral vault-issued credentials or SSH public keys only.",
        )

    # 5. Missing IEEE 802.1AR IDevID / LDevID hardware identity attestation
    has_idevid = bool(re.search(r"\b(idevid|ldevid|802\.1ar|sudi|tpm|hardware-identity|serial-allowlist|device-cert)\b", text, re.I))
    if not has_idevid:
        _add(
            "ZTP-005",
            "high",
            "No IEEE 802.1AR IDevID/SUDI hardware identity or serial allowlist enforced during bootstrap",
            "IEEE 802.1AR / NIST IA-3",
            "Authenticate bootstrapping devices using factory IDevID/SUDI certificates or a signed serial-number allowlist.",
        )

    # 6. Missing pre-bootstrap quarantine / isolated provisioning VLAN
    has_quarantine = bool(re.search(r"\b(quarantine-vlan|provisioning-vlan|ztp-vlan|oob-ztp|isolated-bootstrap|nac-onboarding|mud-url)\b", text, re.I))
    if not has_quarantine:
        _add(
            "ZTP-006",
            "medium",
            "Bootstrap network lacks isolated provisioning VLAN or 802.1X onboarding quarantine",
            "NIST SC-7 / CM-2",
            "Confine unprovisioned devices to a dedicated provisioning VLAN with ACLs permitting only the SZTP server.",
        )

    # 7. ZTP left persistently enabled post-provisioning (auto-reprovision risk)
    has_disable_post = bool(re.search(r"\b(zerotouch\s+disable|ztp\s+disable|auto-disable-ztp|disable-after-bootstrap|one-shot-bootstrap|pnp\s+complete)\b", text, re.I))
    if not has_disable_post:
        _add(
            "ZTP-007",
            "medium",
            "No post-bootstrap ZTP disablement or one-shot lock configured",
            "NIST CM-7 / CM-3",
            "Disable ZTP/PnP agents automatically upon successful onboarding to prevent rogue DHCP re-provisioning.",
        )

    # 8. Missing immutable audit logging of ZTP enrollment events
    has_audit_log = bool(re.search(r"\b(syslog|audit-log|ztp-log|enrollment-log|siem|log-bootstrap)\b", text, re.I))
    if not has_audit_log:
        _add(
            "ZTP-008",
            "low",
            "ZTP bootstrap and certificate enrollment events lack centralized audit logging",
            "NIST AU-2 / AU-12",
            "Forward all SZTP bootstrap, voucher validation, and LDevID enrollment events to centralized SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "sztp_ready": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_ztp_bootstrap_markdown(result: dict[str, Any]) -> str:
    """Render ZTP & Secure Device Bootstrap audit result as executive Markdown."""
    lines = [
        "# Zero-Touch Provisioning (ZTP / SZTP) & Secure Bootstrap Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **SZTP Ready:** {'YES' if result['sztp_ready'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No ZTP bootstrap findings detected. Configuration meets RFC 8572 SZTP baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ztp-secure-bootstrap/audit")
async def api_ztp_bootstrap_audit(request: Request):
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
    res = audit_ztp_secure_bootstrap(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/ztp-secure-bootstrap/audit.md")
async def ui_ztp_bootstrap_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ztp_secure_bootstrap(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported ZTP & Secure Bootstrap Audit ({res['score']}/100)")
    return Response(
        render_ztp_bootstrap_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ztp-secure-bootstrap-audit.md"'},
    )
