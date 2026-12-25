"""Multi-Cloud Firewall Policy Parity & Drift Auditor (AWS / Azure / GCP / On-Prem).

Evaluates security-policy consistency across AWS Network Firewall, Azure Firewall,
GCP Cloud Armor, and on-prem NGFWs: synchronized EDL blocklists (<=24h), zero
divergent allow-any rules, uniform TLS inspection, and unified SIEM log schema.
Aligned with NIST SP 800-53 SC-7, CISA Multi-Cloud Zero Trust, and CIS Cloud.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MCLOUD_PARITY = [
    ("policy_domain", "Multi-cloud firewall policy domain name", "text"),
    ("clouds_covered", "Cloud and on-prem enforcement targets", "text"),
    ("edl_sync_lag_hours", "Max threat-intel/EDL sync lag across clouds in hours (<=24h)", "int"),
    ("divergent_allow_rules", "Count of unapproved divergent allow rules across clouds", "int"),
    ("uniform_tls_policy", "Uniform TLS 1.2+/1.3 inspection and cipher baseline enforced", "bool"),
    ("unified_siem_schema", "Firewall logs normalized to common SIEM schema across clouds", "bool"),
    ("automated_parity_ci", "CI/CD cross-cloud policy parity check runs on every commit", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified multi-cloud policy parity findings", "text"),
]

_DEMO_DOMAINS = [
    {
        "policy_domain": "global-prod-egress-baseline",
        "clouds_covered": "AWS NFW + Azure FW + PAN-OS",
        "edl_sync_lag_hours": 4,
        "divergent_allow_rules": 0,
        "uniform_tls_policy": True,
        "unified_siem_schema": True,
        "automated_parity_ci": True,
    },
    {
        "policy_domain": "regional-analytics-hybrid",
        "clouds_covered": "AWS + GCP + Legacy DMZ",
        "edl_sync_lag_hours": 96,
        "divergent_allow_rules": 11,
        "uniform_tls_policy": False,
        "unified_siem_schema": False,
        "automated_parity_ci": False,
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


def audit_multi_cloud_fw_parity(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DOMAINS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        lag = int(item.get("edl_sync_lag_hours", 999))
        if lag > 24:
            risk += 20
            notes.append(f"EDL threat-intel sync lag {lag}h exceeds 24h cross-cloud SLA")
        div = int(item.get("divergent_allow_rules", 0))
        if div > 0:
            risk += 30
            notes.append(f"{div} divergent allow rules create cross-cloud policy drift")
        if not item.get("uniform_tls_policy", False):
            risk += 20
            notes.append("Inconsistent TLS inspection/cipher policy across clouds")
        if not item.get("unified_siem_schema", False):
            risk += 15
            notes.append("Cloud firewall logs not normalized to unified SIEM schema")
        if not item.get("automated_parity_ci", False):
            risk += 15
            notes.append("Missing automated CI/CD cross-cloud policy parity check")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "policy_domain": str(item.get("policy_domain", "unknown")),
            "clouds_covered": str(item.get("clouds_covered", "unknown")),
            "edl_sync_lag_hours": lag,
            "divergent_allow_rules": div,
            "uniform_tls_policy": bool(item.get("uniform_tls_policy", False)),
            "unified_siem_schema": bool(item.get("unified_siem_schema", False)),
            "automated_parity_ci": bool(item.get("automated_parity_ci", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_multi_cloud_firewall_policy_parity_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CISA Multi-Cloud Zero Trust", "CIS Cloud"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Multi-Cloud Firewall Policy Parity & Drift Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Policy Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Policy Domain | Clouds | EDL Lag (h) | Divergent Rules | Uniform TLS | SIEM Schema | Grade | Findings |",
        "| --- | --- | ---: | ---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['policy_domain']} | {r['clouds_covered']} | {r['edl_sync_lag_hours']} | "
            f"{r['divergent_allow_rules']} | {'Yes' if r['uniform_tls_policy'] else 'No'} | "
            f"{'Yes' if r['unified_siem_schema'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/multi-cloud-fw-policy-parity/audit")
async def api_audit_mcloud_parity(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_multi_cloud_fw_parity(body.get("items"))


@router.post("/network/multi-cloud-fw-policy-parity.md", response_class=PlainTextResponse)
async def md_audit_mcloud_parity(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_multi_cloud_fw_parity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
