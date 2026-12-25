"""Enterprise OSPF-TE (RFC 3630) & IS-IS TE (RFC 5305) Opaque-LSA/TLV Bandwidth, SRLG & Link-Color Hijack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OSPF_TE_RFC3630_ISIS_TE_OPAQUE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/CIS/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3630 (OSPF-TE)', 'RFC 5305 (IS-IS TE)', 'RFC 5307 (GMPLS IS-IS)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('igp_hmac_sha256_protects_all_opaque_te_lsa_and_tlv_flooding', 'OSPFv2/v3 (RFC 5709/7166) and IS-IS (RFC 5310) HMAC-SHA256 authentication protects all Type-10 Opaque TE LSAs and Extended-IS TLVs', 'CRITICAL', 25, 'Enforce HMAC-SHA256 IGP authentication on every TE-enabled adjacency so rogue nodes cannot forge link bandwidth or SRLG TLVs.'), ('opaque_te_lsa_and_te_tlv_flooding_blocked_at_asbr_and_ce_edges', 'Area Border Routers (ABRs) and untrusted PE-CE links disable Opaque Type-10/11 TE LSA origination and filter external TE TLVs', 'CRITICAL', 25, 'Restrict OSPF-TE/IS-IS-TE capability strictly to core P/PE routers and disable TE LSA propagation toward untrusted CE/stub areas.'), ('te_bandwidth_reservation_thresholds_and_dampening_enforced', 'TE link-bandwidth flooding uses percentage-threshold dampening so rapid reservation churn cannot trigger network-wide CSPF storms', 'HIGH', 20, 'Configure flood-threshold steps (e.g., 15%/30%/60%/90%) and hold-down timers on TE bandwidth updates.'), ('srlg_and_admin_group_color_mappings_iac_validated', 'Shared Risk Link Group (SRLG) values and 32-bit/Extended Admin-Group link colors are synchronized via IaC across both link endpoints', 'HIGH', 15, 'Validate symmetric SRLG and link-affinity tags at both ends of every TE trunk so backup LSPs never share a single fiber duct.'), ('te_database_anomaly_and_srlg_drift_siem_alerts', 'Unexpected Opaque-TE LSA originators, SRLG mismatches, and sudden zero-bandwidth link floods stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export TEDB anomaly traps and TE-LSA flood-rate alarms to SIEM to catch traffic-engineering steering attacks.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-te-cspf-p-01', 'platform': 'iosxr-junos-eos-te', 'cidr': '192.0.2.254/32', 'igp_hmac_sha256_protects_all_opaque_te_lsa_and_tlv_flooding': True, 'opaque_te_lsa_and_te_tlv_flooding_blocked_at_asbr_and_ce_edges': True, 'te_bandwidth_reservation_thresholds_and_dampening_enforced': True, 'srlg_and_admin_group_color_mappings_iac_validated': True, 'te_database_anomaly_and_srlg_drift_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ospf-te-rfc3630-isis-te-opaque-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("te_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_ospf_te_rfc3630_isis_te_opaque_tlv_fw_auditor",
        "title": "Enterprise OSPF-TE (RFC 3630) & IS-IS TE (RFC 5305) Opaque-LSA/TLV Bandwidth, SRLG & Link-Color Hijack Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ospf-te-rfc3630-isis-te-opaque-sec/audit")
async def api_audit_fwv95a(request: Request) -> Dict[str, Any]:
    """Run Enterprise OSPF-TE (RFC 3630) & IS-IS TE (RFC 5305) Opaque-LSA/TLV Bandwidth, SRLG & Link-Color Hijack Guard audit."""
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
