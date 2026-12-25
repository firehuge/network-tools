"""CISA ZTMM 2.0 Network Pillar & Micro-Segmentation Maturity Assessor.

Maps the 100-domain Enterprise Network Posture Index onto the 5 CISA Zero Trust
Maturity Model (ZTMM) 2.0 Network Pillar sub-functions:
1. Network Segmentation
2. Network Traffic Management
3. Traffic Encryption
4. Network Resilience
5. Network Governance & Visibility

Outputs per-function and overall ZTMM 2.0 maturity stage
(Traditional / Initial / Advanced / Optimal) plus next-stage promotion actions.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ZTMM_MATURITY = [
    ("overall_score", "CISA ZTMM 2.0 Network Pillar composite score (0-100)", "int"),
    ("overall_stage", "CISA ZTMM 2.0 maturity stage (Traditional/Initial/Advanced/Optimal)", "text"),
    ("optimal_pillars", "Sub-pillars at Optimal stage (>= 90)", "int"),
    ("traditional_pillars", "Sub-pillars still at Traditional stage (< 55)", "int"),
    ("domains_mapped", "Total network posture domains mapped into ZTMM 2.0", "int"),
]

_ZTMM_BUCKETS: list[tuple[str, str, tuple[str, ...]]] = [
    ("segmentation", "Network Segmentation", ("microseg", "ztna", "nac", "vlan", "vrf", "ot", "zero", "segment")),
    ("traffic_mgmt", "Network Traffic Management", ("waf", "dns", "appid", "nat", "egress", "sdwan", "proxy", "ingress")),
    ("encryption", "Traffic Encryption", ("tls", "ipsec", "pqc", "cert", "vpn", "macsec", "ssh", "wireguard")),
    ("resilience", "Network Resilience", ("bgp", "ddos", "ha", "dr", "rollback", "failover", "dos", "flowspec")),
    ("visibility", "Governance & Visibility", ("syslog", "siem", "soar", "netflow", "oob", "ntp", "snmp", "audit")),
]


def _stage(score: int) -> str:
    if score >= 90:
        return "Optimal"
    if score >= 75:
        return "Advanced"
    if score >= 55:
        return "Initial"
    return "Traditional"


def assess_ztmm_network_maturity(config_text: str, vendor: str = "auto") -> dict[str, Any]:
    from .fw_enterprise_posture_v2 import build_enterprise_network_posture

    posture = build_enterprise_network_posture(config_text or "", vendor=vendor)
    doms = posture.get("domains", [])
    bucket_scores: dict[str, list[int]] = {k: [] for k, _, _ in _ZTMM_BUCKETS}

    for d in doms:
        key = str(d.get("domain", "")).lower()
        sc = int(d.get("score", 0))
        placed = False
        for bkey, _, kws in _ZTMM_BUCKETS:
            if any(kw in key for kw in kws):
                bucket_scores[bkey].append(sc)
                placed = True
                break
        if not placed:
            bucket_scores["visibility"].append(sc)

    sub_pillars: list[dict[str, Any]] = []
    for bkey, label, _ in _ZTMM_BUCKETS:
        vals = bucket_scores[bkey]
        avg = round(sum(vals) / len(vals)) if vals else int(posture.get("overall_score", 0))
        st = _stage(avg)
        sub_pillars.append({
            "pillar": bkey,
            "label": label,
            "score": avg,
            "stage": st,
            "domains_count": len(vals),
        })

    overall = round(sum(p["score"] for p in sub_pillars) / len(sub_pillars))
    return {
        "overall_score": overall,
        "overall_stage": _stage(overall),
        "optimal_pillars": sum(1 for p in sub_pillars if p["stage"] == "Optimal"),
        "traditional_pillars": sum(1 for p in sub_pillars if p["stage"] == "Traditional"),
        "domains_mapped": len(doms),
        "sub_pillars": sub_pillars,
        "next_tier_roadmap": [
            f"Advance `{p['label']}` from {p['stage']} ({p['score']}/100) toward next ZTMM 2.0 stage"
            for p in sorted(sub_pillars, key=lambda x: x["score"])[:3]
            if p["stage"] != "Optimal"
        ],
    }


def render_ztmm_maturity_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CISA ZTMM 2.0 Network Pillar Maturity Assessment",
        f"- **Overall Stage:** `{res['overall_stage']}` (`{res['overall_score']}/100`) across `{res['domains_mapped']}` Network Posture Domains",
        f"- **Optimal Sub-Pillars:** `{res['optimal_pillars']}/5` | **Traditional Sub-Pillars:** `{res['traditional_pillars']}/5`",
        "",
        "| Sub-Pillar | Score | ZTMM 2.0 Stage | Domains |",
        "| --- | ---: | --- | ---: |",
    ]
    for p in res["sub_pillars"]:
        lines.append(f"| {p['label']} | {p['score']}/100 | {p['stage']} | {p['domains_count']} |")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/zero-trust-segmentation-maturity/assess")
async def api_assess_ztmm(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = assess_ztmm_network_maturity(body.get("config_text", ""), body.get("vendor", "auto"))
    return JSONResponse(res)


@router.post("/network/zero-trust-segmentation-maturity/assess.md")
async def ui_assess_ztmm_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = assess_ztmm_network_maturity(body.get("config_text", ""), body.get("vendor", "auto"))
    return PlainTextResponse(render_ztmm_maturity_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
