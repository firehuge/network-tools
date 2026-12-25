"""Enterprise CGNAT / Egress NAT-Pool IP Reputation, Port-Exhaustion & Attribution Auditor.

Evaluates outbound NAT/CGNAT pools for deterministic port-block allocation &
RFC 6888 session-mapping logs enabling 100% internal-host forensic attribution,
segregated egress IP pools isolating guest/BYOD/IoT from corporate SaaS-
allowlisted CIDRs, automated RBL/abuse IP-reputation monitoring, per-host NAT
port-exhaustion DoS caps, and SIEM NAT-exhaustion/RBL-hit alerting.
Aligned with RFC 6888 CGNAT Requirements & NIST SP 800-53 AU-3/SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CGNAT_REP = [
    ("egress_nat_pool_name", "Enterprise outbound CGNAT / SNAT egress IP pool", "text"),
    ("nat_gateway_stack", "NAT Stack (Palo Alto DIPP, FortiGate CGNAT, A10 Thunder CGN, AWS NAT Gateway)", "text"),
    ("rfc6888_pba_attribution_logged", "Deterministic Port-Block Allocation (PBA) / RFC 6888 logs guarantee 100% host attribution", "bool"),
    ("guest_byod_egress_ip_segregated", "Guest/BYOD/IoT egress uses separate public IPs from corporate/SaaS-allowlisted CIDRs", "bool"),
    ("rbl_abuse_ip_reputation_mon", "Automated daily RBL/Spamhaus/AbuseIPDB checks monitor all enterprise public egress IPs", "bool"),
    ("per_host_port_exhaustion_capped", "Per-subscriber NAT session/port-exhaustion caps stop one infected host from DoSing egress", "bool"),
    ("nat_exhaustion_rbl_hit_siem", "NAT pool >80% utilization, port-drop spikes and RBL blocklist hits alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified CGNAT / egress NAT-pool IP reputation & attribution findings", "text"),
]

_DEMO_CGNAT = [
    {
        "egress_nat_pool_name": "prod-corp-dipp-pba-segregated-egress",
        "nat_gateway_stack": "Palo Alto PA-5400 DIPP + Dedicated Guest Egress CIDR (RFC 6888 PBA + RBL Mon + Caps)",
        "rfc6888_pba_attribution_logged": True,
        "guest_byod_egress_ip_segregated": True,
        "rbl_abuse_ip_reputation_mon": True,
        "per_host_port_exhaustion_capped": True,
        "nat_exhaustion_rbl_hit_siem": True,
    },
    {
        "egress_nat_pool_name": "legacy-single-ip-pat-shared-guest-corp",
        "nat_gateway_stack": "Single Interface PAT (Corp+Guest Shared IP / No PBA Logs / Uncapped Sessions)",
        "rfc6888_pba_attribution_logged": False,
        "guest_byod_egress_ip_segregated": False,
        "rbl_abuse_ip_reputation_mon": False,
        "per_host_port_exhaustion_capped": False,
        "nat_exhaustion_rbl_hit_siem": False,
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


def audit_cgnat_egress_nat_reputation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CGNAT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("guest_byod_egress_ip_segregated", False):
            risk += 30
            notes.append("Sharing one egress IP between Guest/BYOD and Corp lets infected guest devices get corporate SaaS IPs blocklisted")
        if not item.get("rfc6888_pba_attribution_logged", False):
            risk += 25
            notes.append("Missing RFC 6888 NAT port-block attribution logs prevents tracing abuse/C2 alerts to the internal host")
        if not item.get("per_host_port_exhaustion_capped", False):
            risk += 20
            notes.append("Uncapped per-host NAT sessions let a single malware-infected workstation exhaust all 64k egress ports")
        if not item.get("rbl_abuse_ip_reputation_mon", False):
            risk += 15
            notes.append("Unmonitored egress IP reputation causes sudden CAPTCHA storms and blocked enterprise email/APIs")
        if not item.get("nat_exhaustion_rbl_hit_siem", False):
            risk += 10
            notes.append("NAT port-exhaustion and RBL listing events not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "egress_nat_pool_name": str(item.get("egress_nat_pool_name", "unknown")),
            "nat_gateway_stack": str(item.get("nat_gateway_stack", "unknown")),
            "rfc6888_pba_attribution_logged": bool(item.get("rfc6888_pba_attribution_logged", False)),
            "guest_byod_egress_ip_segregated": bool(item.get("guest_byod_egress_ip_segregated", False)),
            "rbl_abuse_ip_reputation_mon": bool(item.get("rbl_abuse_ip_reputation_mon", False)),
            "per_host_port_exhaustion_capped": bool(item.get("per_host_port_exhaustion_capped", False)),
            "nat_exhaustion_rbl_hit_siem": bool(item.get("nat_exhaustion_rbl_hit_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cgnat_nat64_egress_ip_reputation_abuse_logging_auditor",
        "standards": ["RFC 6888 CGNAT Requirements", "NIST SP 800-53 AU-3/SC-7"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise CGNAT / Egress NAT-Pool IP Reputation, Port-Exhaustion & Attribution Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NAT Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| NAT Pool | Stack | PBA Logs | Seg Egress | RBL Mon | Port Caps | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['egress_nat_pool_name']} | {r['nat_gateway_stack']} | "
            f"{'Yes' if r['rfc6888_pba_attribution_logged'] else 'No'} | "
            f"{'Yes' if r['guest_byod_egress_ip_segregated'] else 'No'} | "
            f"{'Yes' if r['rbl_abuse_ip_reputation_mon'] else 'No'} | "
            f"{'Yes' if r['per_host_port_exhaustion_capped'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cgnat-egress-nat-reputation-log-sec/audit")
async def api_audit_cgnat_rep(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cgnat_egress_nat_reputation(body.get("items"))


@router.post("/network/cgnat-egress-nat-reputation-log-sec.md", response_class=PlainTextResponse)
async def md_audit_cgnat_rep(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cgnat_egress_nat_reputation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
