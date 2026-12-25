"""Enterprise ITU-T G.8032 ERPS Metro Ring Protection & R-APS Control-VLAN Spoofing Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ERPS_G8032_METRO_RING_RAPS_SPOOF_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['ITU-T G.8032v2 (ERPS)', 'MEF 2', 'NIST SP 800-53 SC-5', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('raps_control_vlan_isolated_from_customer_uni_ports', 'G.8032 R-APS control VLANs are pruned from every untrusted customer/access UNI port so hosts cannot inject forged R-APS SF/FS/MS frames', 'CRITICAL', 25, 'Restrict the R-APS control VLAN exclusively to ring-interconnect NNI trunks and drop EtherType 0x8902 R-APS PDUs on all UNI ports.'), ('rpl_owner_and_neighbor_node_ids_statically_pinned', 'Ring Protection Link (RPL) Owner and Neighbor roles are statically configured with verified node IDs and revertive WTR timers', 'CRITICAL', 25, 'Pin RPL Owner/Neighbor roles per G.8032v2 instance and verify WTR/guard/hold-off timers against unauthorized preemption.'), ('raps_pdu_copp_rate_limit_and_md_level_enforced', 'Control-Plane Policing (CoPP) rate-limits R-APS PDUs and enforces strict MEL/MD-level matching to stop ring-flush storm DoS', 'HIGH', 20, 'Apply CoPP rate limits to G.8032 R-APS multicast MAC 01:19:A7:00:00:xx and pin the ERPS MEL level.'), ('manual_and_forced_switch_commands_rbac_gated', 'ERPS Forced Switch (FS) and Manual Switch (MS) commands require AAA TACACS+ command authorization and change-ticket logging', 'HIGH', 15, 'Gate ERPS FS/MS administrative overrides behind TACACS+ per-command authorization and dual-control review.'), ('erps_state_transition_and_rpl_flap_siem_alerts', 'Unexpected ERPS Idle-to-Protection transitions, FDB flushes, and rogue R-APS node-ID frames stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward G.8032 state-change traps and unexpected-node-ID syslogs to SIEM to catch ring-hijack attempts.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'metro-ring-g8032-01', 'platform': 'iosxr-junos-eos-erps', 'cidr': '192.0.2.220/32', 'raps_control_vlan_isolated_from_customer_uni_ports': True, 'rpl_owner_and_neighbor_node_ids_statically_pinned': True, 'raps_pdu_copp_rate_limit_and_md_level_enforced': True, 'manual_and_forced_switch_commands_rbac_gated': True, 'erps_state_transition_and_rpl_flap_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for erps-g8032-metro-ring-raps-spoof-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("erps_nodes") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_erps_g8032_metro_ring_raps_spoof_fw_auditor",
        "title": "Enterprise ITU-T G.8032 ERPS Metro Ring Protection & R-APS Control-VLAN Spoofing Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/erps-g8032-metro-ring-raps-spoof-sec/audit")
async def api_audit_fwv90a(request: Request) -> Dict[str, Any]:
    """Run Enterprise ITU-T G.8032 ERPS Metro Ring Protection & R-APS Control-VLAN Spoofing Guard audit."""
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
