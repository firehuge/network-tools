"""Enterprise FCoE / FIP (T11 FC-BB-5) FCF Snooping, Rogue-Switch Fabric-Join & Storage-VLAN Isolation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_FCOE_FIP_T11_FCF_SNOOPING_SAN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/T11/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['T11 FC-BB-5 (FCoE/FIP)', 'FC-SP-2 (DH-CHAP)', 'NIST SP 800-53 SC-7', 'PCI DSS Req. 1.3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('fip_snooping_enforced_on_all_enode_server_ports', 'FCoE transit/edge switches enforce FIP Snooping (FSB) on every ENode CNA port and dynamically install per-session FCoE ACLs', 'CRITICAL', 25, 'Enable FIP snooping on all FCoE access VLANs so rogue servers cannot spoof Fibre Channel N_Port IDs or bypass fabric zoning.'), ('fcf_trusted_port_role_restricted_to_verified_san_uplinks', 'Only verified Fibre Channel Forwarder (FCF) storage uplinks are marked FIP-trusted, blocking rogue FCF advertisements on host ports', 'CRITICAL', 25, 'Pin FIP-trusted FCF ports exclusively to authorized SAN switches and drop EtherType 0x8914 FCF discovery ads from server ports.'), ('fcoe_storage_vlans_strictly_isolated_from_lan_trunks', 'FCoE/VSAN VLANs (EtherType 0x8906/0x8914) are isolated on dedicated A/B fabric VLANs with zero L3 SVI bridging to corporate LANs', 'HIGH', 20, 'Separate FCoE Fabric-A and Fabric-B VLANs from general IP/vMotion VLANs and never attach an IP SVI to a storage VLAN.'), ('fc_sp2_dh_chap_auth_and_wwpn_hard_zoning_enabled', 'Fabric logins enforce FC-SP-2 DH-CHAP switch/host authentication alongside strict WWPN hardware-enforced SAN zoning', 'HIGH', 15, 'Enforce WWPN hard zoning and FC-SP-2 authentication on FCF fabric joins to prevent unauthorized LUN mounting.'), ('rogue_fcf_and_fip_acl_violation_siem_alerts', 'Rogue FCF discovery frames, FIP snooping ACL drops, and unauthorized FLOGI attempts stream alerts to central SIEM', 'MEDIUM', 15, 'Forward FIP snooping violations and FC fabric-login denials to SIEM for immediate storage-fabric incident triage.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dc-san-fcoe-leaf-01', 'platform': 'nxos-mds-brocade-fcoe', 'cidr': '198.51.100.230/32', 'fip_snooping_enforced_on_all_enode_server_ports': True, 'fcf_trusted_port_role_restricted_to_verified_san_uplinks': True, 'fcoe_storage_vlans_strictly_isolated_from_lan_trunks': True, 'fc_sp2_dh_chap_auth_and_wwpn_hard_zoning_enabled': True, 'rogue_fcf_and_fip_acl_violation_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for fcoe-fip-t11-fcf-snooping-san-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("san_switches") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_fcoe_fip_t11_fcf_snooping_san_fw_auditor",
        "title": "Enterprise FCoE / FIP (T11 FC-BB-5) FCF Snooping, Rogue-Switch Fabric-Join & Storage-VLAN Isolation Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/fcoe-fip-t11-fcf-snooping-san-sec/audit")
async def api_audit_fwv91b(request: Request) -> Dict[str, Any]:
    """Run Enterprise FCoE / FIP (T11 FC-BB-5) FCF Snooping, Rogue-Switch Fabric-Join & Storage-VLAN Isolation Guard audit."""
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
