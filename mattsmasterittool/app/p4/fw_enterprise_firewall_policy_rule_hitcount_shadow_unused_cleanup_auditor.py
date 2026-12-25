"""Enterprise Firewall Rulebase Hygiene, Zero-Hit Stale & Shadowed-Rule Cleanup Auditor.

Evaluates enterprise firewall rulebases (PAN-OS, FortiGate, Check Point, FTD)
for automated 90-day zero-hit rule recertification/pruning, zero shadowed or
unreachable rules, zero any/any/allow or unlogged boundary permits, mandatory
ticket/expiry metadata on exceptions, and SIEM rulebase-drift alerting.
Aligned with PCI-DSS v4.0 Req 1.2.7, NIST SP 800-41 Rev 1 & CIS Controls v8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_RULEBASE = [
    ("firewall_policy_group", "Enterprise firewall device group, VDOM or policy package name", "text"),
    ("fw_vendor", "Firewall Vendor (Palo Alto Panorama, FortiManager, Check Point, Cisco FMC)", "text"),
    ("zero_any_any_boundary_rules", "Zero overly broad any-source/any-dest/any-service allow rules on edge/DMZ", "bool"),
    ("unused_90d_rules_pruned", "Zero-hit rules inactive for >90 days are recertified or decommissioned", "bool"),
    ("zero_shadowed_unreachable_rules", "Zero shadowed/redundant rules obscure security policy intent or hit-counts", "bool"),
    ("exception_ticket_expiry_tagged", "Temporary firewall exceptions carry mandatory change-ticket, owner & expiry tags", "bool"),
    ("all_rules_logged_to_siem", "Every allow and implicit-deny boundary rule logs session-end to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified firewall rulebase hit-count, shadow & cleanup findings", "text"),
]

_DEMO_RULEBASE = [
    {
        "firewall_policy_group": "panorama-dc-prod-edge-dg",
        "fw_vendor": "Palo Alto Panorama (Quarterly Recert + Zero Shadowed + Auto-Expiring Exceptions)",
        "zero_any_any_boundary_rules": True,
        "unused_90d_rules_pruned": True,
        "zero_shadowed_unreachable_rules": True,
        "exception_ticket_expiry_tagged": True,
        "all_rules_logged_to_siem": True,
    },
    {
        "firewall_policy_group": "legacy-branch-vdom-420-unused-rules",
        "fw_vendor": "Legacy Multi-Year Rulebase (Any-Any Temp Rules / 420 Zero-Hit / Shadowed)",
        "zero_any_any_boundary_rules": False,
        "unused_90d_rules_pruned": False,
        "zero_shadowed_unreachable_rules": False,
        "exception_ticket_expiry_tagged": False,
        "all_rules_logged_to_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_fw_rulebase_hitcount_shadow(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_RULEBASE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_any_any_boundary_rules", False):
            risk += 35
            notes.append("Overly broad any/any allow rule on perimeter/DMZ defeats stateful segmentation")
        if not item.get("unused_90d_rules_pruned", False):
            risk += 20
            notes.append("Stale >90-day zero-hit rules leave dormant attack paths and fail PCI-DSS 1.2.7")
        if not item.get("exception_ticket_expiry_tagged", False):
            risk += 20
            notes.append("Temporary firewall exceptions lack owner/ticket/expiry metadata and become permanent")
        if not item.get("zero_shadowed_unreachable_rules", False):
            risk += 15
            notes.append("Shadowed/unreachable rules obscure policy intent and cause unexpected behavior on edits")
        if not item.get("all_rules_logged_to_siem", False):
            risk += 10
            notes.append("Unlogged permit or implicit-deny rules create SOC blind spots")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "firewall_policy_group": str(item.get("firewall_policy_group", "unknown")),
            "fw_vendor": str(item.get("fw_vendor", "unknown")),
            "zero_any_any_boundary_rules": bool(item.get("zero_any_any_boundary_rules", False)),
            "unused_90d_rules_pruned": bool(item.get("unused_90d_rules_pruned", False)),
            "zero_shadowed_unreachable_rules": bool(item.get("zero_shadowed_unreachable_rules", False)),
            "exception_ticket_expiry_tagged": bool(item.get("exception_ticket_expiry_tagged", False)),
            "all_rules_logged_to_siem": bool(item.get("all_rules_logged_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_firewall_policy_rule_hitcount_shadow_unused_cleanup_auditor",
        "standards": ["PCI-DSS v4.0 Req 1.2.7", "NIST SP 800-41 Rev 1", "CIS Controls v8"],
        "total_policy_groups": len(results),
        "critical_policy_groups": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall Rulebase Hygiene, Zero-Hit Stale & Shadowed-Rule Cleanup Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Policy Groups Audited:** {report['total_policy_groups']} ({report['critical_policy_groups']} critical)",
        "",
        "| Policy Group | Vendor | No Any-Any | 90d Pruned | No Shadow | Expiry Tags | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['firewall_policy_group']} | {r['fw_vendor']} | "
            f"{'Yes' if r['zero_any_any_boundary_rules'] else 'No'} | "
            f"{'Yes' if r['unused_90d_rules_pruned'] else 'No'} | "
            f"{'Yes' if r['zero_shadowed_unreachable_rules'] else 'No'} | "
            f"{'Yes' if r['exception_ticket_expiry_tagged'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-rulebase-hitcount-shadow-cleanup/audit")
async def api_audit_rulebase(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_rulebase_hitcount_shadow(body.get("items"))


@router.post("/network/fw-rulebase-hitcount-shadow-cleanup.md", response_class=PlainTextResponse)
async def md_audit_rulebase(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_rulebase_hitcount_shadow(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
