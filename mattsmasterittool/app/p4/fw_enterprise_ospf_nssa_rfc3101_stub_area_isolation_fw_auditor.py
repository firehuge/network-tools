"""Enterprise OSPF NSSA (RFC 3101) Type-7/Type-5 Translator, Stub-Area & Area-0 Backbone-Integrity Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OSPF_NSSA_RFC3101_STUB_AREA_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3101 (OSPF NSSA Option)', 'RFC 2328 (OSPFv2)', 'RFC 5709 (OSPF HMAC-SHA)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('nssa_abr_type7_to_type5_prefix_filter_and_p_bit_guard_enforced', 'NSSA Area Border Routers (ABRs) enforce explicit prefix-list filters on Type-7 to Type-5 translation so stub branches cannot inject rogue external routes into Area 0', 'CRITICAL', 25, 'Apply strict ABR Type-7-to-Type-5 translation prefix filters and suppress unintended P-bit propagation from branch ASBRs.'), ('virtual_links_disabled_or_cryptographically_authenticated', 'Discontiguous-backbone OSPF Virtual Links are eliminated or protected with strong HMAC-SHA256 cryptographic authentication', 'CRITICAL', 25, 'Maintain a contiguous Area 0 backbone without virtual links; where legacy virtual links remain, require HMAC-SHA256 authentication.'), ('stub_and_totally_stubby_areas_block_external_lsa_flooding', 'Branch/DMZ non-backbone areas run as Stub, Totally Stubby, or NSSA with max-lsa limits to contain external route-table exhaustion', 'HIGH', 20, 'Configure non-transit branch areas as Stub/Totally-Stubby/NSSA and enforce `max-lsa` thresholds on all ABRs.'), ('passive_interface_default_blocks_rogue_ospf_adjacencies', 'OSPF `passive-interface default` is enabled across every ABR and ASBR so user/server VLANs cannot form rogue OSPF neighbor adjacencies', 'HIGH', 15, 'Set `passive-interface default` and explicitly un-passive only authenticated router-to-router transit links.'), ('ospf_abr_lsa_overflow_and_nssa_translator_changes_logged_to_siem', 'OSPF max-LSA warnings, NSSA translator elections, and authentication-mismatch drops stream alerts to SIEM', 'MEDIUM', 15, 'Export OSPF ABR LSA-limit alerts, NSSA translator state changes, and neighbor auth failures to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-ospf-abr-nssa-01', 'platform': 'iosxe-nxos-junos-panos-ospf', 'cidr': '203.0.113.223/32', 'nssa_abr_type7_to_type5_prefix_filter_and_p_bit_guard_enforced': True, 'virtual_links_disabled_or_cryptographically_authenticated': True, 'stub_and_totally_stubby_areas_block_external_lsa_flooding': True, 'passive_interface_default_blocks_rogue_ospf_adjacencies': True, 'ospf_abr_lsa_overflow_and_nssa_translator_changes_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ospf-nssa-rfc3101-stub-area-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ospf_abrs') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ospf_nssa_rfc3101_stub_area_isolation_fw_auditor',
        "title": 'Enterprise OSPF NSSA (RFC 3101) Type-7/Type-5 Translator, Stub-Area & Area-0 Backbone-Integrity Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ospf-nssa-rfc3101-stub-area-sec/audit")
async def api_audit_fwv97d(request: Request) -> Dict[str, Any]:
    """Run Enterprise OSPF NSSA (RFC 3101) Type-7/Type-5 Translator, Stub-Area & Area-0 Backbone-Integrity Guard audit."""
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
