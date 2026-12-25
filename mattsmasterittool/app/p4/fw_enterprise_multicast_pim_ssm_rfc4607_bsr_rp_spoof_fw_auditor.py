"""Enterprise Multicast PIM-SM RP/BSR Spoofing & Source-Specific Multicast (SSM, RFC 4607) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MULTICAST_PIM_SSM_RFC4607_RP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4607 (Source-Specific Multicast for IP - 232.0.0.0/8 & ff3x::/32)', 'RFC 7761 (Protocol Independent Multicast - Sparse Mode PIM-SM)', 'RFC 4609 (PIM-SM Multicast Routing Security Issues and Enhancements)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('pim_ssm_enforced_over_asm_for_all_eligible_multicast_groups', 'Multicast applications migrate from Any-Source Multicast (`ASM`) to Source-Specific Multicast (`SSM`, `232.0.0.0/8` / `ff3x::/32`, RFC 4607) with IGMPv3/MLDv2 eliminating Rendezvous Point attack surface', 'CRITICAL', 25, 'Enable PIM-SSM (`ip pim ssm default`) with IGMPv3/MLDv2 and migrate multicast feeds off legacy ASM.'), ('pim_bsr_border_and_static_anycast_rp_block_rogue_rp_hijack', 'Remaining ASM domains enforce `ip pim bsr-border` at every perimeter/partner interface, restrict candidate-RP ACLs, and prefer authenticated Anycast-RP over unauthenticated Auto-RP/BSR', 'CRITICAL', 25, 'Apply `ip pim bsr-border` on all edge interfaces and enforce strict RP-announcement ACLs or static Anycast-RP.'), ('pim_neighbor_filter_and_register_rate_limit_protect_rp_cpu', 'PIM neighbor filters restrict adjacencies to authorized router IPs, and RP `accept-register` ACLs + Register rate-limits block multicast source-spoof CPU DoS', 'HIGH', 20, 'Configure `ip pim neighbor-filter` on all PIM interfaces and `ip pim accept-register` + rate-limiting on every RP.'), ('multicast_rpf_check_and_igmp_max_groups_enforced_on_access', 'Strict Multicast RPF checks and per-interface IGMP/MLD `max-groups` limits prevent multicast state-table exhaustion on access switches and firewalls', 'HIGH', 15, 'Enforce IGMP/MLD `max-groups` caps and access-group ACLs on every host-facing multicast interface.'), ('rogue_pim_neighbor_and_unauthorized_rp_register_logged_siem', 'Rejected PIM neighbor hellos, unauthorized RP-Register attempts, and IGMP `max-groups` overflows stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export PIM neighbor-filter rejections and RP-Register violation logs into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-pim-mcast-01', 'platform': 'iosxe-xr-junos-arista-panos-fortios-frr', 'cidr': '192.0.2.214/32', 'pim_ssm_enforced_over_asm_for_all_eligible_multicast_groups': True, 'pim_bsr_border_and_static_anycast_rp_block_rogue_rp_hijack': True, 'pim_neighbor_filter_and_register_rate_limit_protect_rp_cpu': True, 'multicast_rpf_check_and_igmp_max_groups_enforced_on_access': True, 'rogue_pim_neighbor_and_unauthorized_rp_register_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for multicast-pim-ssm-rfc4607-rp-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('multicast_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_multicast_pim_ssm_rfc4607_bsr_rp_spoof_fw_auditor',
        "title": 'Enterprise Multicast PIM-SM RP/BSR Spoofing & Source-Specific Multicast (SSM, RFC 4607) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/multicast-pim-ssm-rfc4607-rp-sec/audit")
async def api_audit_fwv111d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Multicast PIM-SM RP/BSR Spoofing & Source-Specific Multicast (SSM, RFC 4607) Guard audit."""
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
