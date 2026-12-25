"""Enterprise QoS DSCP Trust-Boundary Remarking & L4S/AccECN (RFC 9330 / RFC 9331) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_QOS_DSCP_TRUST_L4S_RFC9330_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4594 (Configuration Guidelines for DiffServ Service Classes)', 'RFC 9330 / RFC 9331 (Low Latency, Low Loss, and Scalable Throughput - L4S & ECT(1))', 'RFC 2474 (Definition of the Differentiated Services Field - DSCP)', 'NIST SP 800-53 SC-5 (Denial-of-Service Protection)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('untrusted_access_and_isp_edges_remark_dscp_to_cs0_best_effort', 'All untrusted user-access ports and external ISP/partner interfaces bleach inbound DSCP markings to `CS0` (`0`) so attackers cannot spoof `EF` (`46`) or `CS6` (`48`) to starve control/voice queues', 'CRITICAL', 25, 'Enforce ingress QoS remarking to `CS0` (`0`) on all untrusted access and external WAN interfaces.'), ('ef_and_cs6_network_control_priority_queues_strictly_policed', 'Strict-Priority (`EF` voice/real-time) and Network-Control (`CS6` BGP/OSPF/BFD) queues enforce hardware rate-policers so a single compromised endpoint cannot starve routing or management traffic', 'CRITICAL', 25, 'Cap `EF` (<= 25-33%) and `CS6` (<= 5-10%) priority queues with hardware ingress policers on every router and switch.'), ('l4s_ect1_and_ecn_ce_markings_isolated_with_dualpi2_or_sanitized', 'L4S (`ECT(1)` / RFC 9330-9331) traffic is either isolated in DualQ/DualPI2 queues with queue-protection against unresponsive flows or sanitized at non-L4S WAN boundaries', 'HIGH', 20, 'Deploy L4S DualQ queue-protection against unresponsive `ECT(1)` floods, or bleach untrusted ECN bits on non-L4S WAN edges.'), ('vpn_and_overlay_tunnels_enforce_uniform_or_pipe_dscp_model_consistently', 'IPsec, GRE, and VXLAN/GENEVE tunnels enforce a documented Pipe/Short-Pipe DSCP model preventing inner untrusted packets from hijacking underlay priority queues', 'HIGH', 15, 'Configure explicit inner-to-outer DSCP mapping/bleaching policies on all IPsec, GRE, and SD-WAN tunnel interfaces.'), ('priority_queue_policer_drops_and_dscp_spoof_spikes_logged_siem', '`CS6`/`EF` ingress policer drops, L4S queue-protection triggers, and DSCP spoofing spikes stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export QoS priority-queue policer drops and L4S queue-protection telemetry via gNMI/syslog into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-qos-trust-01', 'platform': 'iosxe-xr-junos-arista-panos-fortios-f5', 'cidr': '203.0.113.234/32', 'untrusted_access_and_isp_edges_remark_dscp_to_cs0_best_effort': True, 'ef_and_cs6_network_control_priority_queues_strictly_policed': True, 'l4s_ect1_and_ecn_ce_markings_isolated_with_dualpi2_or_sanitized': True, 'vpn_and_overlay_tunnels_enforce_uniform_or_pipe_dscp_model_consistently': True, 'priority_queue_policer_drops_and_dscp_spoof_spikes_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for qos-dscp-trust-l4s-rfc9330-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('qos_edge_devices') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_qos_dscp_trust_boundary_l4s_rfc9330_fw_auditor',
        "title": 'Enterprise QoS DSCP Trust-Boundary Remarking & L4S/AccECN (RFC 9330 / RFC 9331) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/qos-dscp-trust-l4s-rfc9330-sec/audit")
async def api_audit_fwv113d(request: Request) -> Dict[str, Any]:
    """Run Enterprise QoS DSCP Trust-Boundary Remarking & L4S/AccECN (RFC 9330 / RFC 9331) Guard audit."""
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
