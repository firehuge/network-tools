"""Multi-Site Data-Center Interconnect (DCI) Stretched-L2 Failure-Domain, Split-Brain & Active-Active FW Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 9014 (EVPN Interconnect), NIST SP 800-34 (Contingency Planning), ISO 22301, Uptime Tier III/IV"

CHECKS = [('dci_l2_storm_bum_suppress', 'DCI Edge Unknown-Unicast & Broadcast Storm Suppression on Stretched VLANs', 'critical', 'Enforce EVPN/OTV edge ARP suppression and unknown-unicast/broadcast flood ceilings so a single-site L2 loop cannot cascade across the DCI.'), ('active_active_fw_quorum_sync', 'Active-Active Firewall HA State-Sync Encryption & Third-Site Split-Brain Witness', 'critical', 'Encrypt cross-DC firewall state-sync links and configure an independent third-site/cloud witness to prevent dual-active split-brain traffic blackholes.'), ('ingress_host_route_no_trombone', 'Ingress Host-Route Optimization (/32 EVPN / Anycast GW) Avoiding Tromboning', 'high', 'Advertise /32 workload mobility routes or Anycast gateways per site so migrated VMs do not trombone return traffic asymmetrically across the DCI.'), ('dci_circuit_physical_diversity', 'DCI Optical / MPLS Circuit Physical Path Diversity Verified (Zero Single Cut)', 'high', 'Verify primary and secondary DCI circuits traverse physically diverse fiber conduits, carrier POPs, and building entrance facilities.'), ('primary_dr_fw_rule_parity', 'Automated Primary vs. DR Firewall Policy & Object Parity Drift Auditing', 'high', 'Continuously diff security policies, NAT rules, and address objects between Primary and DR firewall clusters so failover never breaks critical apps or widens exposure.'), ('biannual_site_isolation_drill', 'Bi-Annual Live Site-Isolation & DCI Failover Verification Drills', 'medium', 'Execute live bi-annual site-isolation drills validating BGP route convergence, firewall state failover, and application RTO/RPO targets.')]

COLS_DCI_STRETCHED_L2_SPLITBRAIN_SEC = [
    ("target", "Audited device or fabric identifier", "text"),
    ("mgmt_ip", "Management IP address (RFC 5737 safe)", "text"),
    ("score", "Overall posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("passed_checks", "Count of passing security controls", "int"),
    ("failed_checks", "Count of failing security controls", "int"),
    ("critical_findings", "Count of critical severity gaps", "int"),
    ("high_findings", "Count of high severity gaps", "int"),
    ("risk_level", "Aggregated risk level", "enum"),
    ("audited_at", "UTC audit timestamp", "datetime"),
]

DEFAULT_SAMPLE: Dict[str, Any] = {
    "target": "dci-border-gw-01.example.net",
    "mgmt_ip": "198.51.100.114",
    "controls": {c[0]: (idx % 3 != 0) for idx, c in enumerate(CHECKS)},
}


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


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    data = payload if isinstance(payload, dict) and payload else DEFAULT_SAMPLE
    target = str(data.get("target") or DEFAULT_SAMPLE["target"]).strip()[:120]
    mgmt_ip = str(data.get("mgmt_ip") or DEFAULT_SAMPLE["mgmt_ip"]).strip()[:64]
    raw_controls = data.get("controls") if isinstance(data.get("controls"), dict) else DEFAULT_SAMPLE["controls"]

    findings: List[Dict[str, Any]] = []
    passed = 0
    failed = 0
    critical_cnt = 0
    high_cnt = 0
    weights = {"critical": 25, "high": 18, "medium": 10, "low": 5}
    max_weight = sum(weights.get(c[2], 10) for c in CHECKS)
    lost_weight = 0

    for key, label, severity, guidance in CHECKS:
        ok = bool(raw_controls.get(key, False))
        if ok:
            passed += 1
        else:
            failed += 1
            lost_weight += weights.get(severity, 10)
            if severity == "critical":
                critical_cnt += 1
            elif severity == "high":
                high_cnt += 1
        findings.append({
            "control": key,
            "title": label,
            "severity": severity,
            "status": "pass" if ok else "fail",
            "remediation": "" if ok else guidance,
        })

    score = max(0, min(100, round(100 * (max_weight - lost_weight) / max_weight))) if max_weight else 100
    risk_level = "critical" if critical_cnt > 0 else ("high" if high_cnt > 0 else ("medium" if failed > 0 else "low"))

    return {
        "ok": True,
        "audit_title": "Multi-Site DCI Stretched-L2 Failure-Domain, Split-Brain & Active-Active FW Audit",
        "frameworks": FRAMEWORK_REFS,
        "target": target,
        "mgmt_ip": mgmt_ip,
        "score": score,
        "grade": _grade(score),
        "passed_checks": passed,
        "failed_checks": failed,
        "critical_findings": critical_cnt,
        "high_findings": high_cnt,
        "risk_level": risk_level,
        "findings": findings,
        "audited_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {result['audit_title']}",
        "",
        f"- **Target:** `{result['target']}` (`{result['mgmt_ip']}`)",
        f"- **Score:** `{result['score']}/100` (Grade `{result['grade']}`, Risk `{result['risk_level']}`)",
        f"- **Frameworks:** {result['frameworks']}",
        f"- **Audited At:** {result['audited_at']}",
        "",
        "| Control | Severity | Status | Remediation |",
        "| --- | --- | --- | --- |",
    ]
    for f in result.get("findings", []):
        rem = f.get("remediation") or "Compliant"
        lines.append(f"| `{f['control']}` | {f['severity']} | {f['status']} | {rem} |")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dci-stretched-l2-splitbrain-fw-sec/audit")
async def audit_posture_api(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    result = evaluate_posture(body if isinstance(body, dict) else {})
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown")
    return JSONResponse(result)


@router.get("/network/dci-stretched-l2-splitbrain-fw-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
