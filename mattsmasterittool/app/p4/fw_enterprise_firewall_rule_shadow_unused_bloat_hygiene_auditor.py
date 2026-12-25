"""Enterprise Firewall Rulebase Hygiene (Shadowed, Unused 90d+ & Recertification) Auditor.

Evaluates multi-vendor firewall rulebases (Palo Alto Panorama, FortiManager,
Check Point SmartConsole, Cisco FMC) for zero shadowed rules, 90-day hit-count
pruning of unused rules, zero unapproved any-any permits, annual rule-owner
recertification, and SIEM rule-lifecycle telemetry.
Aligned with PCI-DSS v4.0.1 Req 1.2.7, NIST SP 800-41 Rev 1, and CIS v8 (4.4).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FW_HYGIENE = [
    ("policy_package", "Firewall policy package or device-group name", "text"),
    ("fw_manager", "Manager (Panorama, FortiManager, Check Point, Cisco FMC, Tufin/AlgoSec)", "text"),
    ("zero_shadowed_redundant_rules", "Rulebase free of shadowed, unreachable or conflicting permit/deny rules", "bool"),
    ("unused_90d_rules_pruned", "Rules with zero hit-counts over 90+ days automatically disabled or pruned", "bool"),
    ("no_unapproved_any_any_permits", "Zero unapproved any-source/any-dest/any-service permit rules in prod", "bool"),
    ("semiannual_owner_recertified", "Every permit rule carries a business owner, ticket ID and 6-month recertification", "bool"),
    ("rule_hits_changes_siem", "Rule hit-count telemetry and policy-cleanup commits streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified firewall rulebase hygiene & recertification findings", "text"),
]

_DEMO_HYGIENE = [
    {
        "policy_package": "prod-dc-panorama-perimeter-dg",
        "fw_manager": "Palo Alto Panorama + Automated 90d Hit-Count Pruning",
        "zero_shadowed_redundant_rules": True,
        "unused_90d_rules_pruned": True,
        "no_unapproved_any_any_permits": True,
        "semiannual_owner_recertified": True,
        "rule_hits_changes_siem": True,
    },
    {
        "policy_package": "legacy-4000-rule-bloated-fw",
        "fw_manager": "Unrecertified Multi-Year Rulebase (Any-Any + Shadowed)",
        "zero_shadowed_redundant_rules": False,
        "unused_90d_rules_pruned": False,
        "no_unapproved_any_any_permits": False,
        "semiannual_owner_recertified": False,
        "rule_hits_changes_siem": False,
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


def audit_fw_rulebase_hygiene(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_HYGIENE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("no_unapproved_any_any_permits", False):
            risk += 30
            notes.append("Unapproved any/any/any permit rules violate least-privilege perimeter policy")
        if not item.get("unused_90d_rules_pruned", False):
            risk += 20
            notes.append("Stale rules with zero 90-day hit counts remain active (attack-surface bloat)")
        if not item.get("zero_shadowed_redundant_rules", False):
            risk += 20
            notes.append("Shadowed/conflicting rules obscure true effective firewall enforcement")
        if not item.get("semiannual_owner_recertified", False):
            risk += 15
            notes.append("Rules lack owner/ticket metadata or 6-month PCI 1.2.7 recertification")
        if not item.get("rule_hits_changes_siem", False):
            risk += 15
            notes.append("Rulebase hit-count and policy change telemetry not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "policy_package": str(item.get("policy_package", "unknown")),
            "fw_manager": str(item.get("fw_manager", "unknown")),
            "zero_shadowed_redundant_rules": bool(item.get("zero_shadowed_redundant_rules", False)),
            "unused_90d_rules_pruned": bool(item.get("unused_90d_rules_pruned", False)),
            "no_unapproved_any_any_permits": bool(item.get("no_unapproved_any_any_permits", False)),
            "semiannual_owner_recertified": bool(item.get("semiannual_owner_recertified", False)),
            "rule_hits_changes_siem": bool(item.get("rule_hits_changes_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_firewall_rule_shadow_unused_bloat_hygiene_auditor",
        "standards": ["PCI-DSS v4.0.1 Req 1.2.7", "NIST SP 800-41 Rev 1", "CIS Controls v8 (4.4)"],
        "total_packages": len(results),
        "critical_packages": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall Rulebase Hygiene (Shadowed, Unused 90d+ & Recertification) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Policy Packages Audited:** {report['total_packages']} ({report['critical_packages']} critical)",
        "",
        "| Package | Manager | No Shadow | 90d Pruned | No Any-Any | Recertified | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['policy_package']} | {r['fw_manager']} | "
            f"{'Yes' if r['zero_shadowed_redundant_rules'] else 'No'} | "
            f"{'Yes' if r['unused_90d_rules_pruned'] else 'No'} | "
            f"{'Yes' if r['no_unapproved_any_any_permits'] else 'No'} | "
            f"{'Yes' if r['semiannual_owner_recertified'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-rulebase-shadow-unused-hygiene/audit")
async def api_audit_fw_hygiene(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_rulebase_hygiene(body.get("items"))


@router.post("/network/fw-rulebase-shadow-unused-hygiene.md", response_class=PlainTextResponse)
async def md_audit_fw_hygiene(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_rulebase_hygiene(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
