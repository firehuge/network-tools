"""Enterprise Private VLAN (RFC 5517) Isolated/Community Port-Isolation, Proxy-ARP & Promiscuous-Uplink Leakage Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_PVLAN_RFC5517_ISOLATED_PORT_LEAKAGE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5517 (Private VLANs)', 'NIST SP 800-53 SC-7', 'PCI DSS Req. 1.3', 'CIS L2 Switch Benchmark']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('isolated_secondary_vlan_strictly_blocks_east_west_l2', 'DMZ, guest, and multi-tenant host ports are mapped to RFC 5517 Isolated secondary VLANs blocking all direct L2 host-to-host frames', 'CRITICAL', 25, 'Assign untrusted DMZ/tenant switchports to Isolated PVLANs so compromised hosts cannot reach peers at Layer 2.'), ('local_proxy_arp_disabled_on_primary_svi_gateway', 'Primary VLAN SVI/gateway disables local-proxy-arp (or enforces stateful firewall hairpin inspection) so L3 routing cannot bypass PVLAN isolation', 'CRITICAL', 25, 'Disable local-proxy-arp on the primary PVLAN SVI and force inter-host traffic through a stateful firewall policy if permitted.'), ('promiscuous_ports_restricted_to_authorized_fw_uplinks', 'PVLAN Promiscuous port role is restricted exclusively to verified firewall/router uplinks and blocked on all host-facing ports', 'HIGH', 20, 'Audit switch configs to ensure only authorized firewall/gateway ports hold promiscuous PVLAN mappings.'), ('pvlan_trunk_pruning_and_secondary_vlan_sync_enforced', 'Inter-switch trunks explicitly prune secondary PVLANs where unneeded and preserve primary-to-secondary mappings without VTP drift', 'HIGH', 15, 'Pin PVLAN primary/secondary associations in transparent/off mode and prune secondary VLAN IDs on unrelated trunks.'), ('pvlan_mac_move_and_arp_bypass_siem_alerts', 'Unauthorized promiscuous-port changes, PVLAN MAC-flap events, and gateway ARP-bypass attempts stream to central SIEM', 'MEDIUM', 15, 'Monitor PVLAN config drift and unexpected inter-host ARP/ICMP redirects in SIEM to catch isolation regressions.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dmz-pvlan-5517-sw-01', 'platform': 'nxos-iosxe-eos-pvlan', 'cidr': '198.51.100.210/24', 'isolated_secondary_vlan_strictly_blocks_east_west_l2': True, 'local_proxy_arp_disabled_on_primary_svi_gateway': True, 'promiscuous_ports_restricted_to_authorized_fw_uplinks': True, 'pvlan_trunk_pruning_and_secondary_vlan_sync_enforced': True, 'pvlan_mac_move_and_arp_bypass_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for pvlan-rfc5517-isolated-port-leakage-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("pvlan_domains") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_pvlan_rfc5517_isolated_port_leakage_fw_auditor",
        "title": "Enterprise Private VLAN (RFC 5517) Isolated/Community Port-Isolation, Proxy-ARP & Promiscuous-Uplink Leakage Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/pvlan-rfc5517-isolated-port-leakage-sec/audit")
async def api_audit_fwv89c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Private VLAN (RFC 5517) Isolated/Community Port-Isolation, Proxy-ARP & Promiscuous-Uplink Leakage Guard audit."""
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
