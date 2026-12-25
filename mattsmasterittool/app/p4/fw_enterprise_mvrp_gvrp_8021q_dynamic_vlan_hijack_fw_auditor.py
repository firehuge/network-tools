"""Enterprise IEEE 802.1Q MVRP / GVRP / MMRP Dynamic VLAN & Multicast Registration Hijack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MVRP_GVRP_8021Q_DYNAMIC_VLAN_HIJACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IEEE 802.1Q (MVRP/MMRP)', 'IEEE 802.1ak (MRP)', 'NIST SP 800-53 SC-7', 'CIS L2 Switch Benchmark']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mvrp_gvrp_mmrp_disabled_on_all_access_and_edge_ports', 'IEEE 802.1Q MVRP, legacy GVRP, and MMRP dynamic registration protocols are globally disabled or blocked on every host/edge port', 'CRITICAL', 25, 'Disable MVRP/GVRP/MMRP globally (or restrict strictly to verified core trunks) so endpoints cannot dynamically register arbitrary VLANs.'), ('forbidden_vlan_registration_mode_on_untrusted_trunks', 'Where MRP is required on transit trunks, restricted/forbidden VLAN registration mode blocks creation of unapproved or management VLANs', 'CRITICAL', 25, 'Enforce MVRP registration-mode forbidden/fixed on edge trunks and explicitly forbid dynamic propagation of management/DMZ VLAN IDs.'), ('mrp_multicast_mac_filtered_at_uni_boundaries', 'Untrusted access and carrier UNI ports filter MRP/GARP reserved destination MACs (01:80:C2:00:00:20-2F) in hardware', 'HIGH', 20, 'Drop MRP/GARP reserved multicast frames on access switchports to prevent VLAN-table exhaustion and unauthorized trunk pruning.'), ('static_vlan_allowlists_pinned_on_every_trunk', 'Every inter-switch trunk uses an explicit static allowed-VLAN list rather than dynamic MVRP/GVRP propagation', 'HIGH', 15, 'Replace dynamic VLAN propagation with deterministic static trunk allowed-VLAN lists managed via IaC.'), ('dynamic_vlan_registration_attempt_siem_alerts', 'Any MVRP/GVRP dynamic VLAN add/delete event or MRP PDU drop on an access port triggers a SIEM alert', 'MEDIUM', 15, 'Stream dynamic VLAN registration traps and MRP violation syslogs into SIEM to detect L2 VLAN-hopping probes.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-dist-mvrp-01', 'platform': 'iosxe-aruba-junos-eos-l2', 'cidr': '192.0.2.221/32', 'mvrp_gvrp_mmrp_disabled_on_all_access_and_edge_ports': True, 'forbidden_vlan_registration_mode_on_untrusted_trunks': True, 'mrp_multicast_mac_filtered_at_uni_boundaries': True, 'static_vlan_allowlists_pinned_on_every_trunk': True, 'dynamic_vlan_registration_attempt_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mvrp-gvrp-8021q-dynamic-vlan-hijack-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("l2_switches") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_mvrp_gvrp_8021q_dynamic_vlan_hijack_fw_auditor",
        "title": "Enterprise IEEE 802.1Q MVRP / GVRP / MMRP Dynamic VLAN & Multicast Registration Hijack Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mvrp-gvrp-8021q-dynamic-vlan-hijack-sec/audit")
async def api_audit_fwv90d(request: Request) -> Dict[str, Any]:
    """Run Enterprise IEEE 802.1Q MVRP / GVRP / MMRP Dynamic VLAN & Multicast Registration Hijack Guard audit."""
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
