"""Zero-Trust Micro-Perimeter & Shadow-Rule Policy Drift Auditor.

Evaluates enterprise firewall and microsegmentation policy baselines for zero
any-any/unused >90d shadow rules, automated GitOps golden-baseline diffing,
mandatory change-ticket rule tagging, east-west default-deny enforcement, and
real-time SIEM alerting on out-of-band CLI edits.
Aligned with CISA ZTMM 2.0, NIST SP 800-53 CM-3, and PCI-DSS 4.0 Req 1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ZT_POLICY_DRIFT = [
    ("policy_domain", "Firewall or microsegmentation policy domain name", "text"),
    ("enforcement_plane", "Plane (PAN-OS, FortiOS, Illumio, AWS Network Firewall)", "text"),
    ("zero_any_any_or_shadow_rules", "Zero any-any permit rules and zero unused >90d shadow rules", "bool"),
    ("gitops_baseline_in_sync", "Live ruleset matches signed GitOps golden baseline with zero drift", "bool"),
    ("change_ticket_tags_required", "Every active rule carries a valid CAB change-ticket tag", "bool"),
    ("east_west_default_deny", "Inter-tier east-west policy enforces explicit default-deny", "bool"),
    ("oob_cli_edit_siem_alert", "Out-of-band CLI/GUI edits trigger real-time SIEM alert", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified zero-trust policy drift findings", "text"),
]

_DEMO_DRIFT = [
    {
        "policy_domain": "prod-dc-microseg-panorama",
        "enforcement_plane": "PAN-OS Panorama + Illumio",
        "zero_any_any_or_shadow_rules": True,
        "gitops_baseline_in_sync": True,
        "change_ticket_tags_required": True,
        "east_west_default_deny": True,
        "oob_cli_edit_siem_alert": True,
    },
    {
        "policy_domain": "legacy-branch-fw-manual",
        "enforcement_plane": "Standalone Branch Firewall",
        "zero_any_any_or_shadow_rules": False,
        "gitops_baseline_in_sync": False,
        "change_ticket_tags_required": False,
        "east_west_default_deny": False,
        "oob_cli_edit_siem_alert": False,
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


def audit_zt_microperimeter_drift(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DRIFT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_any_any_or_shadow_rules", False):
            risk += 30
            notes.append("Overly permissive any-any or stale >90d shadow rules present")
        if not item.get("gitops_baseline_in_sync", False):
            risk += 20
            notes.append("Live firewall policy drifted from signed GitOps golden baseline")
        if not item.get("change_ticket_tags_required", False):
            risk += 15
            notes.append("Untagged firewall rules missing CAB change-ticket provenance")
        if not item.get("east_west_default_deny", False):
            risk += 20
            notes.append("East-west inter-tier traffic lacks explicit default-deny")
        if not item.get("oob_cli_edit_siem_alert", False):
            risk += 15
            notes.append("Out-of-band CLI/GUI rule changes do not trigger SIEM alerts")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "policy_domain": str(item.get("policy_domain", "unknown")),
            "enforcement_plane": str(item.get("enforcement_plane", "unknown")),
            "zero_any_any_or_shadow_rules": bool(item.get("zero_any_any_or_shadow_rules", False)),
            "gitops_baseline_in_sync": bool(item.get("gitops_baseline_in_sync", False)),
            "change_ticket_tags_required": bool(item.get("change_ticket_tags_required", False)),
            "east_west_default_deny": bool(item.get("east_west_default_deny", False)),
            "oob_cli_edit_siem_alert": bool(item.get("oob_cli_edit_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_zero_trust_microperimeter_policy_drift_auditor",
        "standards": ["CISA ZTMM 2.0", "NIST SP 800-53 CM-3", "PCI-DSS 4.0 Req 1"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Zero-Trust Micro-Perimeter & Shadow-Rule Policy Drift Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Policy Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Plane | No Shadow/Any | GitOps Sync | Ticket Tags | E-W Deny | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['policy_domain']} | {r['enforcement_plane']} | "
            f"{'Yes' if r['zero_any_any_or_shadow_rules'] else 'No'} | "
            f"{'Yes' if r['gitops_baseline_in_sync'] else 'No'} | "
            f"{'Yes' if r['change_ticket_tags_required'] else 'No'} | "
            f"{'Yes' if r['east_west_default_deny'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/zt-microperimeter-policy-drift/audit")
async def api_audit_zt_drift(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_zt_microperimeter_drift(body.get("items"))


@router.post("/network/zt-microperimeter-policy-drift.md", response_class=PlainTextResponse)
async def md_audit_zt_drift(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_zt_microperimeter_drift(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
