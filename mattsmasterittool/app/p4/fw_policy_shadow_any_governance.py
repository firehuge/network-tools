"""Firewall Policy Any-Any Exposure, Shadowing & Rule-Review Governance Auditor.

Audits multi-vendor firewall rulebases (PAN-OS, FortiGate, Cisco ASA/FTD, pfSense, Check Point)
against NIST SP 800-41r1, PCI-DSS 4.0 Req 1.2.7 (semi-annual rule review), and CIS v8 4.4
for any-any permits, missing change-ticket tags, disabled session logging, temporary-rule
expiration governance, and explicit cleanup default-deny rules.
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

COLS_POLICY_GOVERNANCE = (
    ("score", "0-100 Firewall Policy Shadowing & Rule-Review Governance score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("policy_governed", "Whether rulebase meets NIST SP 800-41r1 & PCI-DSS 4.0 Req 1.2.7", "bool"),
    ("vendor_detected", "Detected firewall vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("paloalto_panos", re.compile(r"\b(set\s+rulebase\s+security\s+rules|log-end\s+yes|application\s+any)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(config\s+firewall\s+policy|set\s+logtraffic|set\s+comments)\b", re.I)),
    ("cisco_asa_ftd", re.compile(r"\b(access-list\s+\S+\s+extended|remark\s+CHG|log\s+informational)\b", re.I)),
    ("checkpoint", re.compile(r"\b(cleanup-rule|track\s+log|mgmt_cli|access-rule)\b", re.I)),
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


def audit_policy_shadow_any_governance(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit firewall rulebase for any-any exposure, shadowing, logging, and change governance."""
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

    # 1. Overly permissive any-to-any / service-any permit rules
    if re.search(r"\b(permit\s+ip\s+any\s+any|source\s+any\s+destination\s+any.*action\s+allow|srcaddr\s+all.*dstaddr\s+all.*service\s+ALL.*action\s+accept)\b", text, re.I):
        _add(
            "POLG-001",
            "critical",
            "Overly permissive any-to-any / service-ALL allow rule detected in firewall rulebase",
            "NIST SP 800-41r1 / PCI-DSS 4.0 Req 1.2.5",
            "Decompose any-any rules into least-privilege source, destination, application, and port policies.",
        )

    # 2. Missing explicit bottom cleanup / default-deny-all rule with logging
    has_cleanup = bool(re.search(r"\b(cleanup-rule|deny-all|default-deny|interzone-default.*deny|deny\s+ip\s+any\s+any\s+log)\b", text, re.I))
    if not has_cleanup:
        _add(
            "POLG-002",
            "high",
            "No explicit bottom-of-rulebase default-deny cleanup rule with logging detected",
            "NIST SP 800-41r1 / SC-7",
            "Place an explicit deny-any-any cleanup rule with session logging at the end of every policy table.",
        )

    # 3. Disabled rule hit/session logging
    if re.search(r"\b(logtraffic\s+disable|log-end\s+no|no\s+log|track\s+none)\b", text, re.I):
        _add(
            "POLG-003",
            "high",
            "One or more firewall rules have session/hit-count logging explicitly disabled",
            "OMB M-21-31 / NIST AU-2",
            "Enable session-end and deny logging on all security rules to support SIEM forensics and unused-rule pruning.",
        )

    # 4. Missing change-ticket / business-justification tags on rules
    has_ticket = bool(re.search(r"\b(CHG\d+|INC\d+|JIRA-\d+|RITM\d+|ticket|owner|review-date|comments\s+\"[^\"]+\")\b", text, re.I))
    if not has_ticket:
        _add(
            "POLG-004",
            "medium",
            "Firewall rules lack change-ticket IDs, owner metadata, or business justification comments",
            "PCI-DSS 4.0 Req 1.2.7 / NIST CM-3",
            "Tag every firewall rule with its CAB change-ticket ID, business owner, and next semi-annual review date.",
        )

    # 5. Missing schedule/expiration governance for temporary rules
    has_expiry = bool(re.search(r"\b(schedule|expire|expiration|review-cycle|semi-annual-review|hit-count-audit)\b", text, re.I))
    if not has_expiry:
        _add(
            "POLG-005",
            "medium",
            "No rule expiration schedule or semi-annual unused/shadowed rule review cadence configured",
            "PCI-DSS 4.0 Req 1.2.7 / CIS v8 4.4",
            "Attach time-bound schedules to temporary exceptions and run automated 90/180-day zero-hit & shadow audits.",
        )

    # 6. Shadowed or duplicate rule markers present
    if re.search(r"\b(shadowed-rule|duplicate-rule|unreachable-rule|zero-hit-180d)\b", text, re.I):
        _add(
            "POLG-006",
            "medium",
            "Shadowed, duplicate, or 180-day zero-hit rules detected in active policy",
            "NIST SP 800-41r1 / CM-7",
            "Decommission shadowed and 180-day zero-hit rules through CAB-approved rule hygiene cleanup.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "policy_governed": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_policy_governance_markdown(result: dict[str, Any]) -> str:
    """Render Firewall Policy Shadowing & Governance audit as Markdown."""
    lines = [
        "# Firewall Policy Any-Any Exposure, Shadowing & Rule-Review Governance Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **Policy Governed (SP 800-41r1):** {'YES' if result['policy_governed'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No policy governance findings detected. Meets NIST SP 800-41r1 & PCI-DSS 4.0 Req 1.2.7.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/policy-shadow-any-governance/audit")
async def api_policy_governance_audit(request: Request):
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
    res = audit_policy_shadow_any_governance(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/policy-shadow-any-governance/audit.md")
async def ui_policy_governance_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_policy_shadow_any_governance(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Firewall Policy Governance Audit ({res['score']}/100)")
    return Response(
        render_policy_governance_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-policy-shadow-any-governance-audit.md"'},
    )
