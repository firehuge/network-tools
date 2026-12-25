"""Enterprise Multicast IGMPv3 (RFC 3376) / MLDv2 (RFC 3810) Querier-Election Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IGMPV3_MLDV2_QUERIER_SPOOF_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3376 (Internet Group Management Protocol, Version 3 - IGMPv3)', 'RFC 3810 (Multicast Listener Discovery Version 2 - MLDv2 for IPv6)', 'RFC 4541 (Considerations for IGMP and MLD Snooping Switches)', 'NIST SP 800-53 SC-7 / SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('igmp_and_mld_snooping_with_mrouter_port_pinning_enabled', 'All L2 access switches enable IGMPv3/MLDv2 snooping with static `mrouter` port pinning on authorized router uplinks, dropping rogue IGMP/MLD General Queries from user access ports', 'CRITICAL', 25, 'Enable IGMPv3/MLDv2 snooping and block unauthorized IGMP/MLD Query packets on all host-facing access ports.'), ('igmpv1_v2_and_mldv1_downgrade_blocked_on_ssm_vlans', 'Access switches and edge routers enforce IGMPv3 (`RFC 3376`) and MLDv2 (`RFC 3810`) minimum versions on SSM VLANs, rejecting legacy IGMPv1/v2 downgrade spoofing', 'CRITICAL', 25, 'Set minimum IGMP version 3 and MLD version 2 on all multicast-enabled VLANs and routed interfaces.'), ('immediate_leave_disabled_on_shared_multi_host_ports', '`fast-leave` / `immediate-leave` is enabled strictly on single-host access ports and disabled on shared/uplink/hypervisor trunks so one spoofed Leave cannot cut off sibling receivers', 'HIGH', 20, 'Restrict IGMP/MLD `immediate-leave` strictly to single-endpoint ports and keep normal group-specific query verification on trunks.'), ('per_port_multicast_group_limit_and_unknown_mcast_drop_active', 'Every access port enforces an IGMP/MLD `max-groups` cap and drops/throttles unregistered unknown multicast flooding', 'HIGH', 15, 'Apply per-port IGMP/MLD `max-groups` limits and unknown-multicast flood suppression across all access VLANs.'), ('rogue_querier_drops_and_igmp_join_floods_streamed_siem', 'Dropped rogue IGMP/MLD Querier frames and per-port `max-groups` overflow events stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward rogue IGMP/MLD querier alerts and multicast-group limit violations into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'access-igmp-snooping-01', 'platform': 'iosxe-nxos-arista-junos-fortiswitch-panos', 'cidr': '198.51.100.262/32', 'igmp_and_mld_snooping_with_mrouter_port_pinning_enabled': True, 'igmpv1_v2_and_mldv1_downgrade_blocked_on_ssm_vlans': True, 'immediate_leave_disabled_on_shared_multi_host_ports': True, 'per_port_multicast_group_limit_and_unknown_mcast_drop_active': True, 'rogue_querier_drops_and_igmp_join_floods_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for igmpv3-mldv2-querier-spoof-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('l2_multicast_vlans') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_igmpv3_rfc3376_mldv2_rfc3810_querier_spoof_fw_auditor',
        "title": 'Enterprise Multicast IGMPv3 (RFC 3376) / MLDv2 (RFC 3810) Querier-Election Spoof Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/igmpv3-mldv2-querier-spoof-sec/audit")
async def api_audit_fwv116b(request: Request) -> Dict[str, Any]:
    """Run Enterprise Multicast IGMPv3 (RFC 3376) / MLDv2 (RFC 3810) Querier-Election Spoof Guard audit."""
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
