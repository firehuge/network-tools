"""Enterprise BIER (RFC 8279 / RFC 8296) Bit Index Explicit Replication BitString-Spoofing & Sub-Domain Isolation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BIER_RFC8279_BITSTRING_MULTICAST_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8279 (BIER Arch)', 'RFC 8296 (BIER Encap)', 'RFC 8401 (IS-IS BIER)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('bier_ethertype_0xab37_and_mpls_bift_blocked_on_edge_ports', 'Untrusted access/CE interfaces drop BIER EtherType 0xAB37 and BIER-MPLS BIFT labels so external hosts cannot inject arbitrary BitStrings', 'CRITICAL', 25, 'Filter EtherType 0xAB37 and disable MPLS/BIER imposition on all untrusted CE/access interfaces.'), ('igp_crypto_auth_protects_bier_bfr_id_and_sub_domain_tlvs', 'IS-IS (RFC 5310) or OSPF cryptographic auth protects all BIER BFR-ID, BFR-prefix, and Sub-Domain TLV advertisements', 'CRITICAL', 25, 'Require HMAC-SHA256 IGP authentication across every BFR adjacency to prevent rogue BFR-ID hijacking or duplicate-ID blackholing.'), ('bier_subdomain_and_bsl_isolated_per_tenant_vrf', 'BIER Sub-Domains and BitString Lengths (BSL) are strictly isolated per multicast tenant VRF with zero cross-domain replication', 'HIGH', 20, 'Pin dedicated BIER Sub-Domain IDs per tenant and block inter-subdomain BitString leakage at BFIR/BFER borders.'), ('bfir_bitstring_fanout_rate_limit_and_entropy_enforced', 'Bit-Forwarding Ingress Routers (BFIRs) enforce per-flow replication rate limits and validate permitted BFER bitmasks', 'HIGH', 15, 'Apply ingress multicast policing and explicit BFER bitmask allowlists on BFIRs to prevent full-BitString amplification DoS.'), ('bier_duplicate_bfrid_and_invalid_bift_siem_alerts', 'Duplicate BFR-ID collisions, invalid BIFT-ID packet drops, and unauthorized BIER EtherType hits stream alerts to SIEM', 'MEDIUM', 15, 'Export BIER IGP collision traps and BIFT drop counters into SIEM for multicast-fabric integrity monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bier-bfir-01', 'platform': 'iosxr-junos-nokia-bier', 'cidr': '192.0.2.252/32', 'bier_ethertype_0xab37_and_mpls_bift_blocked_on_edge_ports': True, 'igp_crypto_auth_protects_bier_bfr_id_and_sub_domain_tlvs': True, 'bier_subdomain_and_bsl_isolated_per_tenant_vrf': True, 'bfir_bitstring_fanout_rate_limit_and_entropy_enforced': True, 'bier_duplicate_bfrid_and_invalid_bift_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bier-rfc8279-bitstring-multicast-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("bier_bfrs") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_bier_rfc8279_bitstring_multicast_spoof_fw_auditor",
        "title": "Enterprise BIER (RFC 8279 / RFC 8296) Bit Index Explicit Replication BitString-Spoofing & Sub-Domain Isolation Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bier-rfc8279-bitstring-multicast-sec/audit")
async def api_audit_fwv94a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BIER (RFC 8279 / RFC 8296) Bit Index Explicit Replication BitString-Spoofing & Sub-Domain Isolation Guard audit."""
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
