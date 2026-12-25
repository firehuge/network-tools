"""Enterprise Network DR, RTO/RPO Failover & Golden-Config Recovery Scorer.

Audits enterprise network site DR readiness against NIST CP-4 (Contingency
Plan Testing) and CP-10 (System Recovery) for:
- Measured failover exceeding RTO target
- Missing immutable/offline golden-config backups
- Missing OOB cellular/secondary recovery path
- Untested dual-carrier BGP failover or stale (>180d) DR tabletop drills.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NET_DR_SCORER = [
    ("sites_evaluated", "Total enterprise network sites audited for DR readiness", "int"),
    ("dr_readiness_score", "NIST CP-4/CP-10 network DR readiness score (0-100)", "int"),
    ("rto_breach_sites", "Sites where measured failover exceeded RTO target", "int"),
    ("missing_immutable_golden", "Sites lacking immutable golden-config backups", "int"),
    ("stale_tabletop_sites", "Sites with > 180 days since last DR tabletop exercise", "int"),
    ("dr_certified", "True when score >= 85 and zero RTO/immutable-backup criticals", "bool"),
]


def score_network_dr_readiness(sites: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(sites or [])
    findings: list[dict[str, Any]] = []
    rto_breach = 0
    no_golden = 0
    stale_tt = 0
    penalties = 0

    for st in items:
        site = str(st.get("site", "unnamed-site"))
        rto_tgt = int(st.get("rto_target_min", 15))
        rto_act = int(st.get("last_failover_actual_min", 60))
        golden = bool(st.get("golden_config_immutable_backup", False))
        oob_cell = bool(st.get("oob_cellular_fallback", False))
        dual_bgp = bool(st.get("dual_carrier_bgp_tested", False))
        tt_age = int(st.get("tabletop_age_days", 365))

        issues: list[str] = []
        sev = "low"

        if rto_act > rto_tgt:
            rto_breach += 1
            penalties += 30
            sev = "critical"
            issues.append(f"Measured failover ({rto_act}m) breaches RTO target ({rto_tgt}m)")
        if not golden:
            no_golden += 1
            penalties += 25
            sev = "critical"
            issues.append("Immutable/offline golden-config backup missing (ransomware recovery risk)")
        if not dual_bgp or not oob_cell:
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Dual-carrier BGP failover untested or OOB cellular recovery path missing")
        if tt_age > 180:
            stale_tt += 1
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append(f"DR tabletop exercise stale ({tt_age}d, >180d NIST CP-4 SLA)")

        if issues:
            findings.append({"site": site, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "sites_evaluated": len(items),
        "dr_readiness_score": score,
        "rto_breach_sites": rto_breach,
        "missing_immutable_golden": no_golden,
        "stale_tabletop_sites": stale_tt,
        "dr_certified": score >= 85 and rto_breach == 0 and no_golden == 0,
        "findings": findings,
    }


def render_network_dr_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network DR, RTO Failover & Golden-Config Recovery Score",
        f"- **Sites Audited:** `{res['sites_evaluated']}` | **DR Score:** `{res['dr_readiness_score']}/100` (Certified: `{res['dr_certified']}`)",
        f"- **RTO Breaches:** `{res['rto_breach_sites']}` | **Missing Immutable Golden:** `{res['missing_immutable_golden']}` | **Stale Tabletop >180d:** `{res['stale_tabletop_sites']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['site']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/resilience-dr-tabletop/score")
async def api_score_net_dr(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = score_network_dr_readiness(body.get("sites"))
    return JSONResponse(res)


@router.post("/network/resilience-dr-tabletop/score.md")
async def ui_score_net_dr_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = score_network_dr_readiness(body.get("sites"))
    return PlainTextResponse(render_network_dr_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
