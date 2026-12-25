"""Enterprise Firewall Rule Hygiene, Shadow/Unused Pruning & Change-Validation Auditor.

Evaluates firewall policy lifecycle governance (Tufin, AlgoSec, FireMon,
Panorama/FortiManager) for quarterly pruning of zero-hit (>90d) & shadowed
rules, zero unapproved any-any/broad-port permits, pre-commit compliance/risk
simulation, mandatory ticket-ID & owner recertification metadata on 100% of
rules, and SIEM emergency-rule-expiration/drift alerting.
Aligned with PCI DSS v4 Req 1.2.7 (6-Month Rule Review) & NIST SP 800-41.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FW_HYGIENE = [
    ("fw_policy_domain", "Enterprise firewall policy governance & rule-lifecycle domain", "text"),
    ("policy_mgmt_stack", "Policy Stack (Tufin Orchestration, AlgoSec, FireMon, Panorama/FortiManager)", "text"),
    ("zero_hit_shadow_pruned_90d", "Zero-hit (>90d unused) & shadowed/redundant rules automatically recertified & pruned", "bool"),
    ("no_unapproved_any_any_rules", "Zero undocumented any-any, broad /8-/16 or high-risk RDP/SMB/SQL internet permits", "bool"),
    ("precommit_risk_sim_gate", "Automated pre-commit risk & compliance simulation blocks toxic rule pushes before commit", "bool"),
    ("ticket_owner_expiry_metadata", "100% of firewall rules carry change-ticket ID, business owner & expiration review date", "bool"),
    ("temp_rule_expiry_drift_siem", "Expired temporary rules & out-of-band CLI rule modifications alert SOC SIEM immediately", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified firewall rule hygiene, shadow/unused pruning & governance findings", "text"),
]

_DEMO_HYGIENE = [
    {
        "fw_policy_domain": "prod-panorama-tufin-automated-hygiene",
        "policy_mgmt_stack": "Panorama + Tufin SecureTrack (90d Pruning + Pre-Commit Risk Gate + Ticket Metadata)",
        "zero_hit_shadow_pruned_90d": True,
        "no_unapproved_any_any_rules": True,
        "precommit_risk_sim_gate": True,
        "ticket_owner_expiry_metadata": True,
        "temp_rule_expiry_drift_siem": True,
    },
    {
        "fw_policy_domain": "legacy-4000-rules-no-owner-any-any",
        "policy_mgmt_stack": "Manual Firewall Rulebase (42% Zero-Hit Rules / Permanent Temp-Any Rules / No Tickets)",
        "zero_hit_shadow_pruned_90d": False,
        "no_unapproved_any_any_rules": False,
        "precommit_risk_sim_gate": False,
        "ticket_owner_expiry_metadata": False,
        "temp_rule_expiry_drift_siem": False,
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


def audit_fw_rule_hygiene_shadow_unused(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_HYGIENE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("no_unapproved_any_any_rules", False):
            risk += 30
            notes.append("Undocumented any-any and broad-port rules collapse zone segmentation and fail PCI DSS Req 1")
        if not item.get("precommit_risk_sim_gate", False):
            risk += 25
            notes.append("Lack of pre-commit risk simulation allows engineers to accidentally expose internal DBs/RDP")
        if not item.get("zero_hit_shadow_pruned_90d", False):
            risk += 20
            notes.append("Stale zero-hit and shadowed rules bloat rulebases and preserve forgotten attacker pivot paths")
        if not item.get("ticket_owner_expiry_metadata", False):
            risk += 15
            notes.append("Rules missing owner/ticket/expiry metadata stall 6-month PCI/SOX recertification audits")
        if not item.get("temp_rule_expiry_drift_siem", False):
            risk += 10
            notes.append("Expired temporary rules and unapproved direct CLI changes not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "fw_policy_domain": str(item.get("fw_policy_domain", "unknown")),
            "policy_mgmt_stack": str(item.get("policy_mgmt_stack", "unknown")),
            "zero_hit_shadow_pruned_90d": bool(item.get("zero_hit_shadow_pruned_90d", False)),
            "no_unapproved_any_any_rules": bool(item.get("no_unapproved_any_any_rules", False)),
            "precommit_risk_sim_gate": bool(item.get("precommit_risk_sim_gate", False)),
            "ticket_owner_expiry_metadata": bool(item.get("ticket_owner_expiry_metadata", False)),
            "temp_rule_expiry_drift_siem": bool(item.get("temp_rule_expiry_drift_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_firewall_rule_hygiene_shadow_unused_cleanup_tufin_algosec_auditor",
        "standards": ["PCI DSS v4 Req 1.2.7", "NIST SP 800-41 Rev 1"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall Rule Hygiene, Shadow/Unused Pruning & Governance Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Policy Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Policy Domain | Stack | 90d Prune | No Any-Any | Risk Gate | Tickets | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['fw_policy_domain']} | {r['policy_mgmt_stack']} | "
            f"{'Yes' if r['zero_hit_shadow_pruned_90d'] else 'No'} | "
            f"{'Yes' if r['no_unapproved_any_any_rules'] else 'No'} | "
            f"{'Yes' if r['precommit_risk_sim_gate'] else 'No'} | "
            f"{'Yes' if r['ticket_owner_expiry_metadata'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-rule-hygiene-shadow-unused-sec/audit")
async def api_audit_fw_hygiene(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_rule_hygiene_shadow_unused(body.get("items"))


@router.post("/network/fw-rule-hygiene-shadow-unused-sec.md", response_class=PlainTextResponse)
async def md_audit_fw_hygiene(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_rule_hygiene_shadow_unused(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
