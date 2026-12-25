"""Enterprise Multicast VLAN Registration (MVR) & PIM Snooping L2 Receiver-Leakage & Source-Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MVR_MULTICAST_VLAN_REG_PIM_SNOOP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/CIS/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4541 (IGMP/MLD Snoop)', 'NIST SP 800-53 SC-7', 'NIST SP 800-53 AC-4', 'CIS L2 Switch Benchmark']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mvr_source_port_role_pinned_to_verified_uplinks_only', 'MVR source-port role is strictly pinned to verified multicast-router uplinks; all host ports are locked to MVR receiver-only mode', 'CRITICAL', 25, 'Lock host switchports to MVR type receiver and forbid MVR source-port assignment on access edges so endpoints cannot inject streams.'), ('mvr_group_allowlist_explicitly_scoped_and_non_overlapping', 'MVR multicast group range is tightly bounded to approved IPTV/streaming groups with zero overlap against internal control/clustering multicast', 'CRITICAL', 25, 'Configure explicit MVR group-address allowlists excluding 224.0.0.0/24 and internal routing/cluster multicast ranges.'), ('pim_snooping_enabled_on_shared_l2_transit_vlans', 'Shared Layer-2 multicast transit VLANs enable PIM Snooping alongside IGMPv3/MLDv2 snooping to prevent flooding streams to non-subscriber routers', 'HIGH', 20, 'Enable IPv4/IPv6 PIM snooping on multi-router L2 transit VLANs so multicast streams only reach routers with active downstream joins.'), ('igmp_profile_and_max_groups_enforced_per_receiver_port', 'Each MVR receiver port enforces an IGMP/MLD group-filter profile and max-groups cap to stop unauthorized channel subscriptions or table DoS', 'HIGH', 15, 'Apply per-port IGMP access-group profiles and max-group limits on every MVR receiver interface.'), ('mvr_source_spoof_and_rogue_pim_hello_siem_alerts', 'Unauthorized multicast source traffic on receiver ports and rogue PIM Hello frames on access VLANs stream alerts to central SIEM', 'MEDIUM', 15, 'Log denied MVR group joins and unexpected PIM Hello drops into SIEM for L2 multicast security visibility.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-mvr-access-01', 'platform': 'iosxe-nxos-aruba-mvr', 'cidr': '203.0.113.254/32', 'mvr_source_port_role_pinned_to_verified_uplinks_only': True, 'mvr_group_allowlist_explicitly_scoped_and_non_overlapping': True, 'pim_snooping_enabled_on_shared_l2_transit_vlans': True, 'igmp_profile_and_max_groups_enforced_per_receiver_port': True, 'mvr_source_spoof_and_rogue_pim_hello_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mvr-multicast-vlan-reg-pim-snoop-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("mvr_switches") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_mvr_multicast_vlan_reg_pim_snoop_fw_auditor",
        "title": "Enterprise Multicast VLAN Registration (MVR) & PIM Snooping L2 Receiver-Leakage & Source-Spoof Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mvr-multicast-vlan-reg-pim-snoop-sec/audit")
async def api_audit_fwv95c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Multicast VLAN Registration (MVR) & PIM Snooping L2 Receiver-Leakage & Source-Spoof Guard audit."""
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
