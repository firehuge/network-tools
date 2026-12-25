"""Network DR, Automated Commit-Confirmed Rollback & Golden-Baseline Attestation Auditor.

Audits multi-vendor network change-safety and disaster-recovery configs (Cisco IOS-XE
archive/rollback, Juniper commit-confirmed, PAN-OS Panorama config-audit, FortiGate
cfg-save revert, Arista configure session) against NIST SP 800-34, CM-2, CM-3, and CP-9.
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

COLS_NET_DR_ROLLBACK = (
    ("score", "0-100 Network DR, Commit-Rollback & Golden-Baseline posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("dr_rollback_ready", "Whether network DR/rollback meets NIST SP 800-34 & CM-2/CP-9", "bool"),
    ("vendor_detected", "Detected network OS / DR platform"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_iosxe", re.compile(r"\b(archive\b|configure\s+replace|rollback\s+timer|write-memory)\b", re.I)),
    ("juniper_junos", re.compile(r"\b(commit\s+confirmed|archival\s+configuration|rollback\s+0)\b", re.I)),
    ("paloalto_panos", re.compile(r"\b(panorama|commit-lock|config-audit|named-snapshot)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(cfg-save\s+revert|cfg-revert-timeout|auto-backup)\b", re.I)),
    ("arista_eos", re.compile(r"\b(configure\s+session|commit\s+timer|config-checkpoint)\b", re.I)),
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


def audit_net_dr_golden_rollback(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit network automated commit-rollback, encrypted off-box backups, and golden-baseline attestation."""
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

    # 1. Missing automated commit-confirmed / rollback timer (remote lockout risk)
    has_rollback = bool(re.search(r"\b(commit\s+confirmed|cfg-save\s+revert|rollback\s+timer|commit\s+timer|configure\s+replace|auto-revert)\b", text, re.I))
    if not has_rollback:
        _add(
            "NDRB-001",
            "high",
            "No automated commit-confirmed or revert-timer rollback configured for remote changes",
            "NIST CM-3 / CP-10",
            "Enforce commit-confirmed / cfg-save revert timers so misconfigurations auto-rollback without OOB lockout.",
        )

    # 2. Unencrypted or plaintext backup transfer (TFTP/FTP/HTTP)
    if re.search(r"\b(tftp://|ftp://|http://.*backup|backup\s+unencrypted)\b", text, re.I):
        _add(
            "NDRB-002",
            "critical",
            "Network configuration backups are transferred over unencrypted TFTP, FTP, or HTTP",
            "NIST CP-9 / SC-8",
            "Transfer all off-box configuration backups exclusively over SCP, SFTP, or HTTPS with TLS 1.2/1.3.",
        )

    # 3. Missing encrypted off-box archival & golden-baseline snapshot
    has_offbox = bool(re.search(r"\b(scp://|sftp://|https://.*backup|archival\s+configuration|named-snapshot|golden-baseline|encrypted-backup)\b", text, re.I))
    if not has_offbox:
        _add(
            "NDRB-003",
            "critical",
            "No encrypted off-box configuration archive or golden-baseline snapshot configured",
            "NIST SP 800-34 / CP-9",
            "Automate encrypted SCP/SFTP/HTTPS off-box config archiving on every commit and maintain golden baselines.",
        )

    # 4. Missing cryptographic hash / drift attestation against golden baseline
    has_hash = bool(re.search(r"\b(sha256|sha512|config-audit|drift-attestation|baseline-hash|git-commit-signed)\b", text, re.I))
    if not has_hash:
        _add(
            "NDRB-004",
            "medium",
            "Configuration backups lack SHA-256 integrity hashing or golden-baseline drift attestation",
            "NIST CM-2 / SI-7",
            "Compute and verify SHA-256 digests on every archived config and alert on unauthorized baseline drift.",
        )

    # 5. Missing documented DR restore / failover drill cadence
    has_drill = bool(re.search(r"\b(dr-drill|restore-test|failover-test|rto-verified|quarterly-restore)\b", text, re.I))
    if not has_drill:
        _add(
            "NDRB-005",
            "medium",
            "No periodic network DR restore test or failover drill cadence recorded",
            "NIST SP 800-34 / CP-4",
            "Run and log quarterly bare-metal/VM configuration restore drills to validate RTO/RPO.",
        )

    # 6. Missing config-change & rollback SIEM alerting
    has_log = bool(re.search(r"\b(log\s+config|syslog|siem|audit-log|change-alert)\b", text, re.I))
    if not has_log:
        _add(
            "NDRB-006",
            "low",
            "Configuration commits, diffs, and rollbacks lack centralized SIEM audit logging",
            "NIST AU-2 / CM-3",
            "Enable config-change logging and forward commit diffs and rollback events to SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "dr_rollback_ready": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_net_dr_rollback_markdown(result: dict[str, Any]) -> str:
    """Render Network DR, Commit-Rollback & Golden-Baseline audit as Markdown."""
    lines = [
        "# Network DR, Automated Commit-Rollback & Golden-Baseline Attestation Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **DR & Rollback Ready:** {'YES' if result['dr_rollback_ready'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No network DR/rollback findings detected. Meets NIST SP 800-34 & CM-2/CP-9 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-dr-golden-rollback/audit")
async def api_net_dr_rollback_audit(request: Request):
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
    res = audit_net_dr_golden_rollback(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/net-dr-golden-rollback/audit.md")
async def ui_net_dr_rollback_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_net_dr_golden_rollback(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Network DR & Golden-Rollback Audit ({res['score']}/100)")
    return Response(
        render_net_dr_rollback_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-net-dr-golden-rollback-audit.md"'},
    )
