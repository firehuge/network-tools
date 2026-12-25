"""Firewall Rule Hit-Count, Recertification & Stale-Policy Decommission Auditor (PCI-DSS 4.0 Req 1.2.7).

Audits multi-vendor firewall policy and hit-count exports (PAN-OS, FortiOS, Cisco ASA/FTD,
Juniper SRX, Check Point) for rule lifecycle hygiene:
- Zero-hit / stale rules (`hit-count 0`, `unused-days >= 90`) eligible for safe decommission.
- Unmanaged temporary / emergency rules lacking expiration or change-ticket governance.
- Overly broad `any/any` or `service any` permit rules requiring least-privilege tightening.
- Shadowed / disabled / redundant policy clutter.
- Missing rule owner, description, or business-justification metadata for 6-month recertification.
- Logging & review-schedule compliance (`log-at-session-end`, `review-date`, PCI-DSS 4.0 Req 1.2.7).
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

COLS_RULE_DECOMMISSION = (
    ("vendor", "Detected or specified firewall platform"),
    ("lifecycle_score", "PCI-DSS 4.0 Req 1.2.7 rule-lifecycle & hygiene score (0-100)", "int"),
    ("lifecycle_grade", "Rule-lifecycle hygiene letter grade (A-F)"),
    ("pci_recert_ready", "Whether policy set passes 6-month PCI-DSS 4.0 Req 1.2.7 recertification baseline", "bool"),
    ("zero_hit_count", "Number of zero-hit / stale rules flagged for decommission", "int"),
    ("checks", "Per-control rule-lifecycle & decommission check outcomes", "list"),
    ("recommendations", "Prioritized rule decommission & recertification actions", "list"),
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
    if any(k in low for k in ("set rulebase", "pan-os", "rule-usage", "log-setting")):
        return "paloalto_panos"
    if any(k in low for k in ("config firewall policy", "set comments", "fortios")):
        return "fortinet_fortios"
    if any(k in low for k in ("access-list", "hitcnt=", "cisco asa", "ftd")):
        return "cisco_asa_ftd"
    if any(k in low for k in ("security policies from-zone", "junos")):
        return "juniper_srx"
    if any(k in low for k in ("checkpoint", "mgmt_cli", "access-rule")):
        return "checkpoint"
    return "generic"


def audit_rule_decommission(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit firewall rule hit-counts, stale rules, and PCI-DSS 4.0 Req 1.2.7 recertification hygiene."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall policy / hit-count export text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    zero_hit_matches = re.findall(
        r"\b(?:hit-count\s+0|hitcnt=0|hits?\s*[:=]\s*0|unused-days\s*[:=]?\s*(?:9\d|\d{3,})|never-hit)\b",
        low,
    )
    zero_hit_count = len(zero_hit_matches)
    no_zero_hit = zero_hit_count == 0

    stale_temp_rules = bool(
        re.search(r"\b(?:temp[-_]rule|emergency[-_]allow|expired|bypass[-_]temp|workaround)\b", low)
    ) and not bool(re.search(r"\b(?:schedule|expire-date|auto-expire|sunset)\b", low))

    broad_any_any = bool(
        re.search(
            r"\b(?:source\s+any\s+destination\s+any.{0,40}action\s+(?:allow|permit)|permit\s+ip\s+any\s+any|srcaddr\s+all.{0,40}dstaddr\s+all.{0,40}action\s+accept)\b",
            low,
            re.DOTALL,
        )
    )

    disabled_or_shadowed = bool(
        re.search(r"\b(?:disabled\s+yes|status\s+disable|shadowed|redundant-rule)\b", low)
    )

    has_owner_metadata = bool(
        re.search(
            r"\b(?:description|comments|owner|ticket|chg\d+|ritm\d+|justification|tag\s+\S+)\b",
            low,
        )
    )

    has_review_and_logging = bool(
        re.search(
            r"\b(?:log-setting|log-end\s+yes|logtraffic\s+all|syslog|review-date|recertified|pci-review)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "zero_hit_stale_rules_decommissioned",
            "status": "pass" if no_zero_hit else "fail",
            "detail": (
                "No zero-hit or >=90-day unused rules detected in policy export"
                if no_zero_hit
                else f"Detected {zero_hit_count} zero-hit / stale rule marker(s) eligible for decommission"
            ),
        },
        {
            "check": "no_broad_any_any_permit_rules",
            "status": "pass" if not broad_any_any else "fail",
            "detail": (
                "No overly broad any-to-any permit rules detected"
                if not broad_any_any
                else "Broad `any/any` permit rule detected; tighten to least-privilege before recertification"
            ),
        },
        {
            "check": "temporary_rules_have_expiration_governance",
            "status": "pass" if not stale_temp_rules else "fail",
            "detail": (
                "No unmanaged temporary or emergency bypass rules without expiry schedule"
                if not stale_temp_rules
                else "Temporary/emergency rule detected without `schedule` or `expire-date` governance"
            ),
        },
        {
            "check": "rule_owner_and_ticket_metadata_present",
            "status": "pass" if has_owner_metadata else "warn",
            "detail": (
                "Rule descriptions, owner tags, or change-ticket references present for recertification"
                if has_owner_metadata
                else "Missing rule descriptions, owner tags, or change-ticket justification metadata"
            ),
        },
        {
            "check": "no_disabled_or_shadowed_policy_clutter",
            "status": "pass" if not disabled_or_shadowed else "warn",
            "detail": (
                "No disabled or shadowed rules cluttering the active rulebase"
                if not disabled_or_shadowed
                else "Disabled or shadowed rules detected; purge after CAB verification"
            ),
        },
        {
            "check": "session_logging_and_recert_audit_trail",
            "status": "pass" if has_review_and_logging else "warn",
            "detail": (
                "Session logging and/or 6-month recertification audit trail markers detected"
                if has_review_and_logging
                else "Session logging or 6-month PCI-DSS 4.0 Req 1.2.7 review markers not detected"
            ),
        },
    ]

    weights = {
        "zero_hit_stale_rules_decommissioned": (25, "Decommission or disable-then-purge zero-hit and >=90-day unused firewall rules via CAB change window."),
        "no_broad_any_any_permit_rules": (25, "Replace broad `any/any` permit rules with explicit source, destination, and App-ID/port constraints (NIST CM-7)."),
        "temporary_rules_have_expiration_governance": (15, "Attach enforced expiration schedules (`schedule`/`expire-date`) to every temporary or emergency firewall rule."),
        "rule_owner_and_ticket_metadata_present": (15, "Require rule owner, business justification, and change-ticket ID (`CHG`/`RITM`) on every rule for 6-month recertification."),
        "no_disabled_or_shadowed_policy_clutter": (10, "Remove long-disabled and shadowed rules to simplify rulebase audits and prevent accidental re-enablement."),
        "session_logging_and_recert_audit_trail": (10, "Enable session-end logging to SIEM and record semi-annual PCI-DSS 4.0 Req 1.2.7 review dates."),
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
        "lifecycle_score": score,
        "lifecycle_grade": _grade(score),
        "pci_recert_ready": no_zero_hit and (not broad_any_any) and (not stale_temp_rules) and score >= 80,
        "zero_hit_count": zero_hit_count,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_rule_decommission_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall Rule Hit-Count & Stale-Policy Decommission Audit (PCI-DSS 4.0 Req 1.2.7)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Lifecycle Score:** **{res['lifecycle_score']} / 100 ({res['lifecycle_grade']})**",
        f"- **PCI-DSS 4.0 Req 1.2.7 Ready:** `{'YES' if res['pci_recert_ready'] else 'NO'}` | **Zero-Hit Rules Flagged:** `{res['zero_hit_count']}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Decommission & Recertification Actions", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/rule-decommission/audit")
async def api_network_rule_decommission_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_rule_decommission(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/rule-decommission/audit.md")
async def ui_network_rule_decommission_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_rule_decommission(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported firewall rule decommission audit ({res['vendor']}, {res['lifecycle_score']}/100)")
    return Response(
        render_rule_decommission_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-rule-decommission-audit.md"'},
    )
