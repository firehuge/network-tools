"""Enterprise IEEE 802.1ag CFM & ITU-T Y.1731 Ethernet OAM Maintenance-Domain Boundary & CCM/LBM Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_CFM_8021AG_Y1731_ETH_OAM_DOMAIN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IEEE 802.1ag (CFM)', 'ITU-T Y.1731 (Eth OAM)', 'MEF 30.1', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ethertype_0x8902_filtered_at_untrusted_uni_edges', 'Untrusted customer/access UNI ports filter or strictly bound EtherType 0x8902 (CFM/Y.1731) frames to prevent rogue OAM injection', 'CRITICAL', 25, 'Drop EtherType 0x8902 on all non-OAM access ports and enforce MD-level boundary filtering at every carrier/campus UNI.'), ('md_level_hierarchy_enforced_customer_provider_operator', 'CFM Maintenance Domain (MD) levels strictly separate Operator/Provider levels (0-4) from Customer levels (5-7) with zero level leakage', 'CRITICAL', 25, 'Enforce MD-level nesting rules so lower-level provider/operator CCMs never leak into customer domains or vice versa.'), ('ccm_lbm_ltm_ais_flood_rate_limited_in_copp', 'Control-Plane Policing (CoPP) rate-limits CCM, LBM/LBR, LTM/LTR, and Y.1731 AIS/LCK/SLM frames to block OAM CPU DoS and false failover', 'HIGH', 20, 'Apply CoPP rate limits to CFM/Y.1731 PDUs so forged AIS or LBM floods cannot trigger false link-down failovers.'), ('mep_id_crosscheck_and_static_remote_mep_allowlist', 'Maintenance End Points (MEPs) enable static remote-MEP cross-check lists and reject unexpected MEP-ID or MAID CCM frames', 'HIGH', 15, 'Configure explicit static remote-MEP IDs and MAID validation on every CFM Maintenance Association.'), ('cfm_crossconnect_error_and_rogue_ccm_siem_alerts', 'CFM xconCCM / errorCCM defects, unexpected MD-level frames, and Y.1731 AIS alarms stream to central SIEM/NOC', 'MEDIUM', 15, 'Forward CFM cross-connect and unexpected-MEP SNMP traps/syslogs to SIEM to detect OAM spoofing or miswired circuits.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'metro-pe-cfm-oam-01', 'platform': 'iosxr-junos-eos-cfm', 'cidr': '203.0.113.210/32', 'ethertype_0x8902_filtered_at_untrusted_uni_edges': True, 'md_level_hierarchy_enforced_customer_provider_operator': True, 'ccm_lbm_ltm_ais_flood_rate_limited_in_copp': True, 'mep_id_crosscheck_and_static_remote_mep_allowlist': True, 'cfm_crossconnect_error_and_rogue_ccm_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for cfm-8021ag-y1731-eth-oam-domain-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("oam_nodes") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_cfm_8021ag_y1731_eth_oam_domain_fw_auditor",
        "title": "Enterprise IEEE 802.1ag CFM & ITU-T Y.1731 Ethernet OAM Maintenance-Domain Boundary & CCM/LBM Spoof Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/cfm-8021ag-y1731-eth-oam-domain-sec/audit")
async def api_audit_fwv89d(request: Request) -> Dict[str, Any]:
    """Run Enterprise IEEE 802.1ag CFM & ITU-T Y.1731 Ethernet OAM Maintenance-Domain Boundary & CCM/LBM Spoof Guard audit."""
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
