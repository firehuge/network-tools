"""Unified Multi-Vendor Firewall & Network CISO Executive Scorecard.

Combines all six multi-vendor firewall/router posture auditors into a single
board-ready executive scorecard in one API call:
1. NIST SP 800-207 Zero-Trust Micro-Segmentation (fw_segmentation)
2. NIST SP 800-77 / FIPS 140-3 IPsec & IKEv2 Crypto (fw_vpn_fips)
3. CISA BOD 23-02 NAT/VIP Exposure (fw_nat_exposure)
4. Unused, Duplicate & Broad Object Hygiene (fw_object_hygiene)
5. NIST SP 800-34 / CP-10 HA & DR Readiness (fw_ha_dr)
6. OMB M-21-31 / NIST SP 800-92 SIEM Logging & Telemetry (fw_siem_logging)
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import (
    apiq,
    fw_ha_dr,
    fw_nat_exposure,
    fw_object_hygiene,
    fw_segmentation,
    fw_siem_logging,
    fw_vpn_fips,
)
from .apiq import ApiError

router = APIRouter()

COLS_CISO_SCORECARD = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("overall_score", "Weighted 0-100 Unified Firewall CISO Posture Score", "int"),
    ("overall_grade", "Executive letter grade (A-F)"),
    ("executive_ready", "Whether the firewall passes all critical federal/enterprise posture gates", "bool"),
    ("omb_m2131_tier", "OMB M-21-31 Event Logging Maturity Tier (EL0-EL3)"),
    ("domains", "Per-domain scores, grades, and key statuses across all 6 firewall auditors", "list"),
    ("top_recommendations", "Top prioritized cross-domain remediation actions", "list"),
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


def build_ciso_scorecard(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Run all 6 multi-vendor firewall auditors and return a unified CISO scorecard."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall/router configuration text")

    seg = fw_segmentation.audit_zero_trust_segmentation(text, vendor=vendor)
    vpn = fw_vpn_fips.audit_vpn_fips(text, vendor=vendor)
    nat = fw_nat_exposure.audit_nat_exposure(text, vendor=vendor)
    obj = fw_object_hygiene.audit_object_hygiene(text, vendor=vendor)
    ha = fw_ha_dr.audit_ha_dr_readiness(text, vendor=vendor)
    siem = fw_siem_logging.audit_siem_logging(text, vendor=vendor)

    detected_vendor = next(
        (d.get("vendor") for d in (ha, siem, nat, obj, vpn, seg) if d.get("vendor") and d.get("vendor") != "generic"),
        (vendor or "generic").strip().lower() or "generic",
    )

    domains = [
        {"domain": "zero_trust_segmentation", "standard": "NIST SP 800-207", "score": int(seg["segmentation_score"]), "grade": seg["segmentation_grade"], "ready": int(seg["segmentation_score"]) >= 80},
        {"domain": "vpn_ipsec_fips", "standard": "FIPS 140-3 / SP 800-77", "score": int(vpn["fips_score"]), "grade": vpn["fips_grade"], "ready": bool(vpn["fips_140_3_ready"])},
        {"domain": "nat_bod2302_exposure", "standard": "CISA BOD 23-02", "score": int(nat["exposure_score"]), "grade": nat["exposure_grade"], "ready": bool(nat["cisa_bod_23_02_ready"])},
        {"domain": "object_tcam_hygiene", "standard": "Policy / TCAM Hygiene", "score": int(obj["hygiene_score"]), "grade": obj["hygiene_grade"], "ready": int(obj["hygiene_score"]) >= 80},
        {"domain": "ha_dr_readiness", "standard": "NIST SP 800-34 / CP-10", "score": int(ha["ha_score"]), "grade": ha["ha_grade"], "ready": bool(ha["ha_failover_ready"])},
        {"domain": "siem_logging_telemetry", "standard": "OMB M-21-31 / SP 800-92", "score": int(siem["logging_score"]), "grade": siem["logging_grade"], "ready": bool(siem["siem_ready"])},
    ]

    overall = round(sum(d["score"] for d in domains) / len(domains))
    recs: list[str] = []
    for src in (nat, siem, ha, vpn, seg, obj):
        for r in (src.get("recommendations") or [])[:2]:
            if r not in recs:
                recs.append(r)

    return {
        "vendor": detected_vendor,
        "overall_score": overall,
        "overall_grade": _grade(overall),
        "executive_ready": overall >= 80 and bool(nat["cisa_bod_23_02_ready"]) and bool(siem["siem_ready"]),
        "omb_m2131_tier": siem["omb_m2131_tier"],
        "domains": domains,
        "top_recommendations": recs[:8],
        "generated_at": now(),
    }


def render_ciso_scorecard_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Unified Multi-Vendor Firewall & Network CISO Executive Scorecard",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Overall Posture:** **{res['overall_score']} / 100 ({res['overall_grade']})**",
        f"- **Executive Ready:** `{'YES' if res['executive_ready'] else 'NO'}` | **OMB M-21-31 Tier:** **{res['omb_m2131_tier']}**",
        "",
        "| Domain | Standard | Score | Grade | Gate Ready |",
        "| --- | --- | ---: | :---: | :---: |",
    ]
    for d in res.get("domains") or []:
        lines.append(f"| `{d['domain']}` | {d['standard']} | {d['score']} | {d['grade']} | {'PASS' if d['ready'] else 'FAIL'} |")
    if res.get("top_recommendations"):
        lines.extend(["", "## Top Prioritized Remediations", ""])
        for r in res["top_recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/ciso-scorecard/audit")
async def api_network_ciso_scorecard(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = build_ciso_scorecard(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ciso-scorecard/audit.md")
async def ui_network_ciso_scorecard_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = build_ciso_scorecard(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported Unified Firewall CISO Scorecard ({res['vendor']}, {res['overall_score']}/100)")
    return Response(
        render_ciso_scorecard_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-firewall-ciso-scorecard.md"'},
    )
