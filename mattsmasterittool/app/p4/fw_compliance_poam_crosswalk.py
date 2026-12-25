"""100-Domain Multi-Framework Network Compliance Crosswalk & Automated POA&M Generator.

Maps all 100 domains of MMIT's Enterprise Network & Firewall Security Posture Index
across 6 Federal & Enterprise compliance frameworks:
- NIST SP 800-53 Rev 5
- CMMC 2.0 Level 2 (NIST SP 800-171r2)
- FedRAMP High
- PCI-DSS 4.0
- CISA Zero Trust Maturity Model (ZTMM 2.0)
- NSA CNSA 2.0

Automatically generates FedRAMP / CMMC Plan of Action & Milestones (POA&M) entries
with weakness IDs, control families, SLA due windows (15d/30d/90d/180d), and
boardroom Markdown exports.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_COMPLIANCE_POAM = [
    ("domains_evaluated", "Total network posture domains evaluated (up to 100)", "int"),
    ("overall_posture_score", "Overall 100-domain network posture score (0-100)", "int"),
    ("poam_items_generated", "Total FedRAMP/CMMC POA&M items generated for gaps", "int"),
    ("critical_poam_count", "Critical (15-day SLA) POA&M items", "int"),
    ("high_poam_count", "High (30-day SLA) POA&M items", "int"),
    ("frameworks_mapped", "Total compliance frameworks crosswalked (6)", "int"),
]

_FRAMEWORKS = (
    ("nist_800_53_r5", "NIST SP 800-53 Rev 5", "SC-7 / AC-17 / AU-6 / SI-4"),
    ("cmmc_l2_800_171", "CMMC 2.0 Level 2 (NIST 800-171r2)", "3.13.1 / 3.13.6 / 3.1.12"),
    ("fedramp_high", "FedRAMP High Baseline", "SC-7(5) / SC-8(1) / IR-4"),
    ("pci_dss_4_0", "PCI-DSS 4.0", "Req 1 / Req 4 / Req 6.4 / Req 10"),
    ("cisa_ztmm_2_0", "CISA Zero Trust Maturity Model 2.0", "Network / Identity / Visibility"),
    ("nsa_cnsa_2_0", "NSA CNSA 2.0 Quantum-Resilient Suite", "ML-KEM / ML-DSA / AES-256-GCM"),
)


def _sla_for_score(score: int) -> tuple[str, int]:
    if score < 40:
        return "critical", 15
    if score < 65:
        return "high", 30
    if score < 85:
        return "medium", 90
    return "low", 180


def generate_compliance_poam_crosswalk(
    config_text: str,
    vendor: str = "auto",
    only_gaps: bool = True,
    max_poam_items: int = 50,
) -> dict[str, Any]:
    from . import fw_enterprise_posture_v2

    posture = fw_enterprise_posture_v2.build_enterprise_network_posture(config_text, vendor=vendor)
    domains = posture.get("domains", [])
    overall = int(posture.get("overall_score", 0))

    # Build per-framework readiness summary
    framework_scores: list[dict[str, Any]] = []
    for fw_key, fw_name, control_family in _FRAMEWORKS:
        # Weight PQC/crypto domains slightly higher for CNSA 2.0 while keeping full 100-domain coverage
        if fw_key == "nsa_cnsa_2_0":
            subset = [d for d in domains if any(k in d["domain"] for k in ("pqc", "tls", "ipsec", "macsec", "cert", "ssh", "sdwan", "wireguard"))] or domains
        elif fw_key == "pci_dss_4_0":
            subset = [d for d in domains if any(k in d["domain"] for k in ("pci", "waf", "tls", "nac", "microseg", "appid", "log", "nat", "shadow"))] or domains
        else:
            subset = domains
        avg = round(sum(int(d.get("score", 0)) for d in subset) / max(1, len(subset)))
        framework_scores.append({
            "framework_id": fw_key,
            "framework_name": fw_name,
            "primary_controls": control_family,
            "domains_mapped": len(subset),
            "readiness_score": avg,
            "status": "compliant" if avg >= 85 else ("partial" if avg >= 60 else "non_compliant"),
        })

    # Generate FedRAMP / CMMC POA&M rows
    poam_rows: list[dict[str, Any]] = []
    sorted_domains = sorted(domains, key=lambda d: int(d.get("score", 0)))
    idx = 1
    for d in sorted_domains:
        sc = int(d.get("score", 0))
        if only_gaps and sc >= 85:
            continue
        sev, sla_days = _sla_for_score(sc)
        poam_rows.append({
            "poam_id": f"POAM-NET-{idx:03d}",
            "domain_key": d["domain"],
            "weakness_name": d["label"],
            "current_score": sc,
            "severity": sev,
            "sla_days": sla_days,
            "nist_800_53_control": "SC-7 / AC-17 / AU-6",
            "cmmc_l2_practice": "SC.L2-3.13.1 / SC.L2-3.13.6",
            "milestone_plan": f"Remediate {d['domain']} findings using MMIT Remediation CLI Synthesizer, validate via automated posture re-audit, and attach evidence bundle.",
        })
        idx += 1
        if len(poam_rows) >= max_poam_items:
            break

    crit_count = sum(1 for r in poam_rows if r["severity"] == "critical")
    high_count = sum(1 for r in poam_rows if r["severity"] == "high")

    return {
        "domains_evaluated": len(domains),
        "overall_posture_score": overall,
        "poam_items_generated": len(poam_rows),
        "critical_poam_count": crit_count,
        "high_poam_count": high_count,
        "frameworks_mapped": len(framework_scores),
        "framework_crosswalk": framework_scores,
        "poam_rows": poam_rows,
    }


def render_compliance_poam_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# 100-Domain Network Compliance Crosswalk & FedRAMP/CMMC POA&M Export",
        f"- **Domains Evaluated:** `{res['domains_evaluated']}` | **Overall Posture Score:** `{res['overall_posture_score']}/100`",
        f"- **POA&M Items Generated:** `{res['poam_items_generated']}` (Critical 15d: `{res['critical_poam_count']}`, High 30d: `{res['high_poam_count']}`)",
        "",
        "## Multi-Framework Readiness Crosswalk",
        "| Framework | Controls | Domains Mapped | Readiness Score | Status |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for fw in res["framework_crosswalk"]:
        lines.append(
            f"| {fw['framework_name']} | {fw['primary_controls']} | {fw['domains_mapped']} | {fw['readiness_score']}/100 | `{fw['status']}` |"
        )
    lines += [
        "",
        "## Automated POA&M Schedule",
        "| POA&M ID | Domain | Severity | SLA (Days) | Score | Controls |",
        "| --- | --- | --- | ---: | ---: | --- |",
    ]
    for row in res["poam_rows"][:25]:
        lines.append(
            f"| `{row['poam_id']}` | `{row['domain_key']}` | **{row['severity'].upper()}** | {row['sla_days']} | {row['current_score']}/100 | {row['nist_800_53_control']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/compliance-poam-crosswalk/generate")
async def api_generate_compliance_poam(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = generate_compliance_poam_crosswalk(
        str(body.get("config_text", "")),
        vendor=str(body.get("vendor", "auto")),
        only_gaps=bool(body.get("only_gaps", True)),
        max_poam_items=int(body.get("max_poam_items", 50)),
    )
    return JSONResponse(res)


@router.post("/network/compliance-poam-crosswalk/generate.md")
async def ui_generate_compliance_poam_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = generate_compliance_poam_crosswalk(
        str(body.get("config_text", "")),
        vendor=str(body.get("vendor", "auto")),
        only_gaps=bool(body.get("only_gaps", True)),
        max_poam_items=int(body.get("max_poam_items", 50)),
    )
    return PlainTextResponse(render_compliance_poam_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
