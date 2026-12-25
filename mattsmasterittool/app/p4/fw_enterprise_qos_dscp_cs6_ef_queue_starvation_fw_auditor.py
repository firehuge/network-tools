"""Enterprise QoS DSCP Trust-Boundary Remarking & CS6/EF Control-Plane Priority-Queue Starvation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_QOS_DSCP_CS6_EF_STARVATION_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 2474 (DiffServ DSCP)', 'RFC 4594 (DiffServ Service Classes)', 'RFC 6192 (Control-Plane Protection)', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('untrusted_edge_remarks_forged_ef_cs6_cs7_to_best_effort', 'Untrusted access, guest, and internet-edge interfaces remark incoming DSCP markings (including forged EF/CS6/CS7) to CS0 Best-Effort', 'CRITICAL', 25, 'Enforce ingress DSCP trust-boundary remarking to CS0 on all untrusted user, guest, and internet-facing ports.'), ('strict_policing_cap_enforced_on_ef_and_cs6_priority_queues', 'Low-Latency Priority Queues (EF / DSCP 46 and CS6 / DSCP 48) enforce strict bandwidth policing caps so rogue floods cannot starve other classes', 'CRITICAL', 25, 'Cap EF and CS6 strict-priority queues with explicit policers (for example <= 20-30% link capacity) to prevent priority-queue starvation.'), ('copp_protects_bgp_ospf_bfd_and_ssh_control_plane_queues', 'Control-Plane Policing (CoPP) isolates and rate-limits BGP, OSPF, BFD, and management SSH from bulk data-plane congestion', 'HIGH', 20, 'Deploy hardware CoPP classes separating routing control protocols (CS6) and management traffic from untrusted punt traffic.'), ('wred_ecn_congestion_avoidance_enabled_on_bulk_wan_queues', 'WRED/ECN active queue management is configured on WAN/DCI bulk queues to prevent TCP global synchronization and tail-drop blackouts', 'HIGH', 15, 'Enable DSCP-based WRED/ECN profiles on AF and Best-Effort WAN egress queues.'), ('priority_queue_tail_drops_and_copp_violations_streamed_to_siem', 'Sustained EF/CS6 policer drops and CoPP violation counters stream alerts to SIEM/NPM for DoS early warning', 'MEDIUM', 15, 'Export QoS priority-queue drop counters and CoPP violation telemetry into SIEM and network monitoring dashboards.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-edge-qos-boundary-01', 'platform': 'iosxe-junos-arista-panos-qos', 'cidr': '192.0.2.213/32', 'untrusted_edge_remarks_forged_ef_cs6_cs7_to_best_effort': True, 'strict_policing_cap_enforced_on_ef_and_cs6_priority_queues': True, 'copp_protects_bgp_ospf_bfd_and_ssh_control_plane_queues': True, 'wred_ecn_congestion_avoidance_enabled_on_bulk_wan_queues': True, 'priority_queue_tail_drops_and_copp_violations_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for qos-dscp-cs6-ef-starvation-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('qos_boundaries') or data.get("items") or [_DEFAULT_ITEM]
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [_DEFAULT_ITEM]

    results: List[Dict[str, Any]] = []
    passing = 0
    total_score = 0

    for idx, entry in enumerate(raw_items):
        item = entry if isinstance(entry, dict) else {}
        name = str(item.get("name") or f"node-{idx + 1}")
        platform = str(item.get("platform") or _DEFAULT_ITEM["platform"])
        cidr = str(item.get("cidr") or _DEFAULT_ITEM["cidr"])

        score = 0
        failed: List[Dict[str, Any]] = []
        for key, label, severity, weight, remediation in _CHECKS:
            if bool(item.get(key, False)):
                score += weight
            else:
                failed.append(
                    {
                        "check": key,
                        "label": label,
                        "severity": severity,
                        "weight": weight,
                        "remediation": remediation,
                    }
                )

        compliant = score >= 85
        if compliant:
            passing += 1
        total_score += score
        results.append(
            {
                "name": name,
                "platform": platform,
                "cidr": cidr,
                "score": score,
                "compliant": compliant,
                "failed_controls": failed,
            }
        )

    count = len(results)
    avg = round(total_score / count, 2) if count else 0.0
    return {
        "status": "ok",
        "module": 'fw_enterprise_qos_dscp_cs6_ef_queue_starvation_fw_auditor',
        "title": 'Enterprise QoS DSCP Trust-Boundary Remarking & CS6/EF Control-Plane Priority-Queue Starvation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/qos-dscp-cs6-ef-starvation-sec/audit")
async def api_audit_fwv96d(request: Request) -> Dict[str, Any]:
    """Run Enterprise QoS DSCP Trust-Boundary Remarking & CS6/EF Control-Plane Priority-Queue Starvation Guard audit."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router on FastAPI app."""
    app.include_router(router)
