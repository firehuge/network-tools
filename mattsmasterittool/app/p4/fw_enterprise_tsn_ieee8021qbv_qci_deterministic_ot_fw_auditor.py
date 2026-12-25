"""Enterprise Industrial Time-Sensitive Networking (TSN / IEEE 802.1Qbv/Qci) Deterministic OT Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_TSN_IEEE8021QBV_QCI_OT_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['IEEE 802.1Qbv (TAS)', 'IEEE 802.1Qci (PSFP)', 'IEEE 802.1AS-2020 (gPTP)', 'IEC 62443-3-3']

_CHECKS = [('psfp_8021qci_stream_policing', 'IEEE 802.1Qci Per-Stream Filtering and Policing (PSFP) enforces per-stream SDU/rate ceilings to block frame-injection DoS', 'CRITICAL', 25, 'Enable IEEE 802.1Qci PSFP stream gates and flow meters on all TSN ingress ports to drop rogue or babbling-idiot bursts.'), ('gptp_8021as_gm_authenticated', 'IEEE 802.1AS-2020 gPTP Grandmaster election locked to authenticated master ports (BMCA rogue-clock hijack blocked)', 'CRITICAL', 25, 'Pin gPTP Grandmaster roles to redundant hardened clock ports, block Announce messages from untrusted endpoints, and enable PTP security TLV.'), ('tas_8021qbv_gcl_signed', 'IEEE 802.1Qbv Time-Aware Shaper Gate Control Lists (GCLs) integrity-checked and restricted to signed CNC updates', 'HIGH', 20, 'Restrict Time-Aware Shaper schedule updates exclusively to the Centralized Network Configuration (CNC) controller with change-hash auditing.'), ('cnc_cuc_netconf_mtls_locked', 'CNC/CUC TSN control plane uses NETCONF/SSH or RESTCONF/mTLS on isolated OOB management VLAN', 'HIGH', 15, 'Enforce mTLS/SSH key auth on all CNC/CUC YANG configuration interfaces and isolate them from production OT data rings.'), ('tsn_ring_drop_and_jitter_siem', 'PSFP gate-drop counters, gPTP sync-loss alarms, and deterministic jitter threshold breaches exported to SIEM', 'MEDIUM', 15, 'Stream IEEE 802.1Qci drop counters and gPTP offset excursions in real time to the OT SOC SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'plant1-robotics-tsn-ring-a', 'platform': 'cisco-ie3400-tsn', 'cidr': '192.0.2.103/32', 'psfp_8021qci_stream_policing': True, 'gptp_8021as_gm_authenticated': True, 'tas_8021qbv_gcl_signed': True, 'cnc_cuc_netconf_mtls_locked': True, 'tsn_ring_drop_and_jitter_siem': True},
]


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


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against enterprise firewall/network security controls."""
    records = items if isinstance(items, list) and len(items) > 0 else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_score = 0
    total_crit = 0
    total_high = 0

    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        score = 100
        findings: list[dict[str, Any]] = []
        crit_cnt = 0
        high_cnt = 0

        for field, desc, severity, weight, remediation in _CHECKS:
            passed = bool(item.get(field, False))
            if not passed:
                score = max(0, score - weight)
                if severity == "CRITICAL":
                    crit_cnt += 1
                elif severity == "HIGH":
                    high_cnt += 1
                findings.append({
                    "control": field,
                    "severity": severity,
                    "weight": weight,
                    "description": desc,
                    "remediation": remediation,
                })

        status = "PASS" if score >= 85 and crit_cnt == 0 else ("WARN" if score >= 65 and crit_cnt == 0 else "FAIL")
        total_score += score
        total_crit += crit_cnt
        total_high += high_cnt
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit_cnt,
            "high_findings": high_cnt,
            "findings": findings,
        })

    avg_score = round(total_score / max(1, len(rows)))
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "auditor": "TSN IEEE 802.1Qbv/Qci OT Guard",
        "title": "Enterprise Industrial Time-Sensitive Networking (TSN / IEEE 802.1Qbv/Qci) Deterministic OT Firewall Auditor",
        "standards": _STANDARDS,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/tsn-ieee8021qbv-qci-ot-fw-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("tsn_domains") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/tsn-ieee8021qbv-qci-ot-fw-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
