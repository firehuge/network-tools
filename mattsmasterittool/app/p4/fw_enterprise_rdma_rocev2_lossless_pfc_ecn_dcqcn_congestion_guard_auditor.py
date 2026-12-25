"""Enterprise RDMA / RoCEv2 Lossless PFC Watchdog & ECN Congestion Guard Auditor.

Evaluates lossless Ethernet RoCEv2 AI/HPC and NVMe/TCP-RDMA fabrics for
Priority Flow Control (PFC / IEEE 802.1Qbb) Watchdog protection preventing
pause-frame deadlocks and malicious PFC-storm DoS, ECN/DCQCN early congestion
marking, edge DSCP trust-boundary remarking ACLs (blocking untrusted hosts
from forging lossless priority queues), per-tenant RoCEv2 VRF isolation, and
SIEM/telemetry alerting on PFC watchdog triggers.
Aligned with IEEE 802.1Qbb (PFC), IETF RFC 3168 (ECN) & NIST SP 800-53 SC-5.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ROCEV2_PFC = [
    ("rocev2_fabric_domain", "Enterprise RDMA / RoCEv2 lossless PFC & ECN fabric domain", "text"),
    ("rocev2_switch_stack", "RoCEv2 Stack (Arista 7800R3/7060X5, NVIDIA Spectrum-X, Cisco Nexus 9000)", "text"),
    ("pfc_watchdog_deadlock_active", "Hardware PFC Watchdog enforces pause-storm detection & auto-drop recovery", "bool"),
    ("ecn_dcqcn_thresholds_tuned", "ECN / DCQCN WRED thresholds tuned across leaf/spine before PFC pause triggers", "bool"),
    ("edge_dscp_trust_boundary_acl", "Ingress QoS trust-boundary ACLs prevent untrusted hosts from forging lossless DSCP", "bool"),
    ("tenant_rocev2_vrf_isolated", "Multi-tenant RoCEv2 RDMA queues & UDP/4791 flows isolated per tenant VRF/VLAN", "bool"),
    ("pfc_storm_watchdog_siem_alert", "PFC watchdog triggers, pause-frame storms & ECN saturation events alert NOC/SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified RDMA / RoCEv2 lossless PFC & ECN security findings", "text"),
]

_DEMO_ROCE = [
    {
        "rocev2_fabric_domain": "prod-ai-spectrumx-rocev2-lossless",
        "rocev2_switch_stack": "NVIDIA Spectrum-X / Arista 7060X5 (PFC Watchdog + DCQCN ECN + DSCP Trust ACL)",
        "pfc_watchdog_deadlock_active": True,
        "ecn_dcqcn_thresholds_tuned": True,
        "edge_dscp_trust_boundary_acl": True,
        "tenant_rocev2_vrf_isolated": True,
        "pfc_storm_watchdog_siem_alert": True,
    },
    {
        "rocev2_fabric_domain": "legacy-unprotected-pfc-rdma-cluster",
        "rocev2_switch_stack": "Unprotected RoCEv2 Leaf/Spine (No PFC Watchdog / Blind DSCP Trust / Shared VLAN)",
        "pfc_watchdog_deadlock_active": False,
        "ecn_dcqcn_thresholds_tuned": False,
        "edge_dscp_trust_boundary_acl": False,
        "tenant_rocev2_vrf_isolated": False,
        "pfc_storm_watchdog_siem_alert": False,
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


def audit_rocev2_pfc_ecn_guard(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ROCE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("pfc_watchdog_deadlock_active", False):
            risk += 30
            notes.append("Disabled PFC Watchdog allows a faulty or malicious NIC to emit continuous pause frames and deadlock the entire fabric")
        if not item.get("edge_dscp_trust_boundary_acl", False):
            risk += 25
            notes.append("Blind DSCP trust on access ports lets untrusted hosts inject traffic into lossless RDMA priority queues")
        if not item.get("ecn_dcqcn_thresholds_tuned", False):
            risk += 20
            notes.append("Untuned ECN/DCQCN thresholds trigger cascading head-of-line blocking and PFC pause storms under load")
        if not item.get("tenant_rocev2_vrf_isolated", False):
            risk += 15
            notes.append("Shared RoCEv2 UDP/4791 VLANs expose multi-tenant RDMA memory transfers to cross-tenant snooping")
        if not item.get("pfc_storm_watchdog_siem_alert", False):
            risk += 10
            notes.append("PFC watchdog activations and pause-frame anomalies are not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "rocev2_fabric_domain": str(item.get("rocev2_fabric_domain", "unknown")),
            "rocev2_switch_stack": str(item.get("rocev2_switch_stack", "unknown")),
            "pfc_watchdog_deadlock_active": bool(item.get("pfc_watchdog_deadlock_active", False)),
            "ecn_dcqcn_thresholds_tuned": bool(item.get("ecn_dcqcn_thresholds_tuned", False)),
            "edge_dscp_trust_boundary_acl": bool(item.get("edge_dscp_trust_boundary_acl", False)),
            "tenant_rocev2_vrf_isolated": bool(item.get("tenant_rocev2_vrf_isolated", False)),
            "pfc_storm_watchdog_siem_alert": bool(item.get("pfc_storm_watchdog_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_rdma_rocev2_lossless_pfc_ecn_dcqcn_congestion_guard_auditor",
        "standards": ["IEEE 802.1Qbb (PFC)", "IETF RFC 3168 (ECN)", "NIST SP 800-53 SC-5"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise RDMA / RoCEv2 Lossless PFC Watchdog & ECN Congestion Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **RoCEv2 Fabrics Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| RoCEv2 Domain | Switch Stack | PFC Watchdog | ECN/DCQCN | DSCP ACL | VRF Iso | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['rocev2_fabric_domain']} | {r['rocev2_switch_stack']} | "
            f"{'Yes' if r['pfc_watchdog_deadlock_active'] else 'No'} | "
            f"{'Yes' if r['ecn_dcqcn_thresholds_tuned'] else 'No'} | "
            f"{'Yes' if r['edge_dscp_trust_boundary_acl'] else 'No'} | "
            f"{'Yes' if r['tenant_rocev2_vrf_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/rdma-rocev2-pfc-ecn-dcqcn-guard-sec/audit")
async def api_audit_rocev2_pfc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_rocev2_pfc_ecn_guard(body.get("items"))


@router.post("/network/rdma-rocev2-pfc-ecn-dcqcn-guard-sec.md", response_class=PlainTextResponse)
async def md_audit_rocev2_pfc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_rocev2_pfc_ecn_guard(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
