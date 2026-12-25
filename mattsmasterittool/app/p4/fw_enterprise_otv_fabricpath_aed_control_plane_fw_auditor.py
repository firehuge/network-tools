"""Enterprise OTV (Overlay Transport Virtualization) & FabricPath AED-Election & Control-Plane Auth Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OTV_FABRICPATH_AED_CONTROL_PLANE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5310 (IS-IS Crypto Auth)', 'Cisco OTV DCI Architecture', 'IEEE 802.1D/Q STP Isolation', 'NIST SP 800-53 SC-7 / SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('otv_isis_overlay_hmac_sha256_control_plane_auth_enabled', 'OTV IS-IS overlay control-plane adjacencies enforce cryptographic HMAC authentication so rogue DCI edge devices cannot inject MAC reachability', 'CRITICAL', 25, 'Configure IS-IS cryptographic keychain authentication across every OTV overlay adjacency and adjacency-server peer.'), ('aed_dual_homing_site_vlan_and_split_brain_guard_verified', 'Authoritative Edge Device (AED) election runs over a dedicated, redundant Site-VLAN with split-brain detection to prevent dual-active L2 loops', 'CRITICAL', 25, 'Dedicate a resilient Site-VLAN between dual-homed OTV edge devices and verify single-AED ownership per extended VLAN.'), ('stp_bpdu_isolation_and_unknown_unicast_flood_suppression_enforced', 'OTV edge interfaces block STP BPDUs across DCI sites and suppress unknown-unicast flooding plus ARP/ND broadcast storms', 'HIGH', 20, 'Enable OTV ARP-ND cache suppression, suppress unknown unicast across the overlay, and confirm zero STP BPDU propagation between sites.'), ('otv_overlay_transport_encrypted_with_ipsec_or_macsec', 'OTV UDP/GRE DCI overlay transport traversing WAN/dark-fiber links is encrypted with IPsec (AES-256-GCM) or WAN MACsec', 'HIGH', 15, 'Wrap OTV overlay transport in IPsec AES-256-GCM or IEEE 802.1AE MACsec across all inter-datacenter links.'), ('otv_aed_failover_and_rogue_mac_move_events_logged_to_siem', 'OTV AED role transitions, adjacency flaps, and cross-site MAC-move storms stream alerts to SIEM', 'MEDIUM', 15, 'Export OTV IS-IS adjacency changes, AED failover traps, and rapid MAC-move alerts to SIEM for DCI stability monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dci-otv-aed-edge-01', 'platform': 'nxos-iosxe-otv-fabricpath', 'cidr': '198.51.100.211/32', 'otv_isis_overlay_hmac_sha256_control_plane_auth_enabled': True, 'aed_dual_homing_site_vlan_and_split_brain_guard_verified': True, 'stp_bpdu_isolation_and_unknown_unicast_flood_suppression_enforced': True, 'otv_overlay_transport_encrypted_with_ipsec_or_macsec': True, 'otv_aed_failover_and_rogue_mac_move_events_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for otv-fabricpath-aed-control-plane-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('otv_edges') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_otv_fabricpath_aed_control_plane_fw_auditor',
        "title": 'Enterprise OTV (Overlay Transport Virtualization) & FabricPath AED-Election & Control-Plane Auth Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/otv-fabricpath-aed-control-plane-sec/audit")
async def api_audit_fwv96b(request: Request) -> Dict[str, Any]:
    """Run Enterprise OTV (Overlay Transport Virtualization) & FabricPath AED-Election & Control-Plane Auth Guard audit."""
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
