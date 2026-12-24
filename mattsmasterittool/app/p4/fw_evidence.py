"""Unified CMMC Level 2 & FedRAMP Network/Firewall Evidence Bundle Collector.

Aggregates live posture from:
- NIST SP 800-41 Rev 1 Firewall Rule-Hygiene Scorecard (all 8 firewall adapters)
- External Perimeter Fleet Scoreboard (CISA BOD 18-01 + NIST SP 800-52 Rev 2 TLS + OWASP)
- Executive Network Intel Summary (BGP MANRS/RPKI, Cloud Egress EDLs, MITRE ATT&CK STIX, Threat Blocklists)

Produces auditor-ready JSON (/api/v1/network/compliance/evidence-bundle) and Markdown
(/network/compliance/evidence-bundle.md) evidence packs with auto-generated POA&M items.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq, net_intel as NINT, rule_hygiene as RHYG
from .apiq import ApiError

router = APIRouter()

COLS_FW_EVIDENCE_BUNDLE = (
    ("bundle_id", "Deterministic SHA-256 evidence bundle fingerprint"),
    ("generated_at", "UTC ISO timestamp when the evidence bundle was generated"),
    ("org_id", "Organization ID evaluated", "int"),
    ("overall_score", "Composite CMMC L2 / FedRAMP network readiness score (0-100)", "int"),
    ("overall_grade", "Composite readiness letter grade (A-F)"),
    ("cmmc_l2_ready", "Whether all critical CMMC L2 network/boundary practices pass", "bool"),
    ("fedramp_ready", "Whether all critical FedRAMP SC/AU/CM/SI network controls pass", "bool"),
    ("practices", "Control-by-control CMMC L2 & FedRAMP network evidence records", "list"),
    ("poam_items", "Auto-generated Plan of Action & Milestones (POA&M) remediation items", "list"),
    ("sources", "Underlying live subsystem scores and counts", "object"),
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


def build_network_evidence_bundle(
    org_id: int = 1,
    *,
    hygiene_report: Optional[dict[str, Any]] = None,
    perimeter_scoreboard: Optional[dict[str, Any]] = None,
    intel_summary: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Build a unified CMMC L2 / FedRAMP network & firewall evidence bundle."""
    rep = hygiene_report if hygiene_report is not None else RHYG.load_org_rule_hygiene(org_id)
    nist41 = RHYG.compute_nist_800_41_scorecard(rep, org_id=org_id)
    perim = perimeter_scoreboard if perimeter_scoreboard is not None else NINT.get_perimeter_scoreboard(limit=100)
    intel = intel_summary if intel_summary is not None else NINT.get_network_intel_summary()

    ctrl_by_sec = {c["section"]: c for c in (nist41.get("controls") or [])}
    c41 = ctrl_by_sec.get("NIST SP 800-41 §4.1", {"finding_count": 0, "status": "pass"})
    c42 = ctrl_by_sec.get("NIST SP 800-41 §4.2", {"finding_count": 0, "status": "pass"})
    c43 = ctrl_by_sec.get("NIST SP 800-41 §4.3", {"finding_count": 0, "status": "pass"})
    c44 = ctrl_by_sec.get("NIST SP 800-41 §4.4", {"finding_count": 0, "status": "pass"})
    c45 = ctrl_by_sec.get("NIST SP 800-41 §4.5", {"finding_count": 0, "status": "pass"})

    tot_dom = int(perim.get("total_domains") or 0)
    tls_ok = tot_dom > 0 and int(perim.get("nist_800_52_pass_count") or 0) == tot_dom
    bod_ok = tot_dom > 0 and int(perim.get("bod_18_01_pass_count") or 0) == tot_dom
    counts = dict(intel.get("counts") or {})
    edl_iocs = int(counts.get("iocs") or 0)
    bgp_cnt = int(counts.get("bgp_origin") or 0)

    practices = [
        {
            "cmmc_id": "SC.L2-3.13.1",
            "fedramp_id": "SC-7",
            "title": "Boundary Protection & Default-Deny Firewall Policy",
            "status": c41["status"],
            "evidence": f"NIST SP 800-41 §4.1 evaluated {nist41['rules_evaluated']} rule(s) across {nist41['devices_evaluated']} device(s); {c41['finding_count']} overly-permissive finding(s).",
        },
        {
            "cmmc_id": "SC.L2-3.13.5",
            "fedramp_id": "SC-7(11)",
            "title": "Management Plane & Subnetwork Isolation",
            "status": c43["status"],
            "evidence": f"NIST SP 800-41 §4.3 administrative-port exposure check: {c43['finding_count']} exposed management port finding(s).",
        },
        {
            "cmmc_id": "SC.L2-3.13.8",
            "fedramp_id": "SC-8",
            "title": "Transmission Confidentiality & NIST SP 800-52 Rev 2 TLS",
            "status": "pass" if tls_ok else ("warn" if tot_dom == 0 else "fail"),
            "evidence": f"{perim.get('nist_800_52_pass_count', 0)}/{tot_dom} external domain(s) passing NIST SP 800-52 Rev 2 TLS; {perim.get('bod_18_01_pass_count', 0)}/{tot_dom} passing CISA BOD 18-01.",
        },
        {
            "cmmc_id": "AU.L2-3.3.1",
            "fedramp_id": "AU-2",
            "title": "Firewall Policy Audit Logging & Accountability",
            "status": c44["status"],
            "evidence": f"NIST SP 800-41 §4.4 logging/accountability check: {c44['finding_count']} rule(s) missing logging or description.",
        },
        {
            "cmmc_id": "CM.L2-3.4.2",
            "fedramp_id": "CM-6",
            "title": "Firewall Configuration Hygiene (Shadow, Redundant & Stale Rules)",
            "status": "pass" if (c42["finding_count"] + c45["finding_count"]) == 0 else ("fail" if c42["status"] == "fail" else "warn"),
            "evidence": f"Shadowed/redundant findings: {c42['finding_count']}; stale/disabled rules: {c45['finding_count']}.",
        },
        {
            "cmmc_id": "SI.L2-3.14.6",
            "fedramp_id": "SI-4",
            "title": "Continuous Perimeter, BGP Route-Hijack & Threat EDL Monitoring",
            "status": "pass" if (edl_iocs > 0 and bgp_cnt > 0 and bod_ok) else ("warn" if (edl_iocs > 0 or bgp_cnt > 0) else "fail"),
            "evidence": f"Cached threat blocklist IOCs: {edl_iocs}; BGP/MANRS audits: {bgp_cnt}; MITRE ATT&CK STIX catalogs: {int(counts.get('mitre_catalog') or 0)}.",
        },
    ]

    poam_items: list[dict[str, Any]] = []
    for idx, pr in enumerate(practices, start=1):
        if pr["status"] != "pass":
            poam_items.append(
                {
                    "poam_id": f"POAM-NET-{idx:02d}",
                    "cmmc_id": pr["cmmc_id"],
                    "fedramp_id": pr["fedramp_id"],
                    "severity": "high" if pr["status"] == "fail" else "medium",
                    "weakness": pr["title"],
                    "evidence": pr["evidence"],
                    "recommended_action": f"Remediate {pr['cmmc_id']} / {pr['fedramp_id']} findings and re-run MMIT network compliance audit.",
                }
            )

    pass_cnt = sum(1 for pr in practices if pr["status"] == "pass")
    warn_cnt = sum(1 for pr in practices if pr["status"] == "warn")
    fail_cnt = sum(1 for pr in practices if pr["status"] == "fail")
    overall_score = round(((pass_cnt * 100) + (warn_cnt * 60)) / len(practices))
    overall_grade = _grade(overall_score)
    ready = fail_cnt == 0 and overall_score >= 80
    ts = now()

    fingerprint_src = json.dumps(
        {"org_id": org_id, "score": overall_score, "practices": [(p["cmmc_id"], p["status"]) for p in practices]},
        sort_keys=True,
    ).encode("utf-8")
    bundle_id = "EV-" + hashlib.sha256(fingerprint_src).hexdigest()[:12].upper()

    return {
        "bundle_id": bundle_id,
        "generated_at": ts,
        "org_id": int(org_id),
        "overall_score": overall_score,
        "overall_grade": overall_grade,
        "cmmc_l2_ready": ready,
        "fedramp_ready": ready,
        "practices": practices,
        "poam_items": poam_items,
        "sources": {
            "nist_800_41_score": nist41["overall_score"],
            "nist_800_41_grade": nist41["overall_grade"],
            "perimeter_avg_score": int(perim.get("avg_score") or 0),
            "perimeter_domains": tot_dom,
            "network_intel_counts": counts,
        },
    }


def render_evidence_bundle_markdown(bundle: dict[str, Any]) -> str:
    """Render auditor-ready CMMC L2 & FedRAMP network evidence pack in Markdown."""
    lines = [
        f"# CMMC Level 2 & FedRAMP Network/Firewall Evidence Pack (`{bundle['bundle_id']}`)",
        "",
        f"- **Generated (UTC):** `{bundle['generated_at']}`",
        f"- **Organization ID:** `{bundle['org_id']}`",
        f"- **Composite Readiness Score:** **{bundle['overall_score']} / 100 ({bundle['overall_grade']})**",
        f"- **CMMC L2 Ready:** `{'YES' if bundle['cmmc_l2_ready'] else 'NO'}` | **FedRAMP Ready:** `{'YES' if bundle['fedramp_ready'] else 'NO'}`",
        "",
        "## Control Evidence Matrix",
        "",
        "| CMMC L2 | FedRAMP | Control | Status | Live Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for pr in bundle.get("practices") or []:
        lines.append(
            f"| {pr['cmmc_id']} | {pr['fedramp_id']} | {pr['title']} | {str(pr['status']).upper()} | {pr['evidence']} |"
        )
    if bundle.get("poam_items"):
        lines.extend(["", "## Auto-Generated POA&M Items", "", "| POA&M ID | Controls | Severity | Weakness | Recommended Action |", "| --- | --- | --- | --- | --- |"])
        for pm in bundle["poam_items"]:
            lines.append(
                f"| {pm['poam_id']} | {pm['cmmc_id']} / {pm['fedramp_id']} | {str(pm['severity']).upper()} | {pm['weakness']} | {pm['recommended_action']} |"
            )
    lines.append("")
    return "\n".join(lines)


@router.get("/network/compliance/evidence-bundle.md")
def ui_network_compliance_evidence_md(u=Depends(user)):
    org_id = int(u.get("active_org") or 1) if isinstance(u, dict) else 1
    bundle = build_network_evidence_bundle(org_id=org_id)
    md = render_evidence_bundle_markdown(bundle)
    audit(u, f"Exported CMMC L2 / FedRAMP network evidence pack {bundle['bundle_id']} (org {org_id})")
    return Response(
        md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-network-evidence-{bundle["bundle_id"]}.md"'},
    )


@router.get("/api/v1/network/compliance/evidence-bundle")
def api_network_compliance_evidence_bundle(request: Request, org_id: Optional[int] = None):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)
    return JSONResponse(build_network_evidence_bundle(org_id=target_org))
