"""Enterprise MPLS-TE SRLG (Shared Risk Link Group, RFC 4202/4203) & Explicit-Path (ERO) Diversity & Hijack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MPLS_TE_SRLG_ERO_DIVERSITY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4202 (GMPLS Routing / SRLG)', 'RFC 4203 (OSPF SRLG Extensions)', 'RFC 3209 (RSVP-TE ERO)', 'NIST SP 800-53 SC-5 / CP-10']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('primary_and_secondary_lsps_enforce_strict_srlg_disjointness', 'Primary and standby MPLS-TE / SR-TE LSPs enforce strict SRLG disjointness so a single fiber cut or shared conduit never takes down both paths', 'CRITICAL', 25, 'Assign accurate SRLG IDs per physical fiber conduit/carrier and configure `srlg-disjoint` constraints on redundant LSP pairs.'), ('rsvp_te_ero_strict_hop_validation_blocks_loose_path_hijack', 'Explicit Route Objects (EROs) validate strict next-hop membership and reject unauthorized loose-hop detours through untrusted transit nodes', 'CRITICAL', 25, 'Enforce strict ERO hop validation and admin-group affinity bitmasks so critical LSPs cannot detour through untrusted or high-risk links.'), ('igp_srlg_and_te_link_tlvs_protected_by_crypto_authentication', 'OSPF-TE and IS-IS TE SRLG advertisements are protected with HMAC-SHA256 IGP authentication so attackers cannot spoof link-risk groups', 'HIGH', 20, 'Require cryptographic IGP authentication on every PE/P router advertising SRLG and TE metric TLVs.'), ('frr_bypass_tunnels_verify_srlg_and_bandwidth_admission_caps', 'Fast-Reroute (FRR) facility/one-to-one bypass tunnels honor SRLG exclusion and bandwidth admission limits to prevent cascading congestion', 'HIGH', 15, 'Enable SRLG-aware FRR bypass path computation and cap over-subscription ratios on backup links.'), ('srlg_constraint_violations_and_ero_reroutes_streamed_to_siem', 'LSP fallback to non-disjoint paths, ERO rejection events, and FRR cutovers stream real-time alerts to SIEM/NPM', 'MEDIUM', 15, 'Forward MPLS-TE SRLG-violation traps and ERO path-change events into SIEM for transport resilience monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-te-srlg-headend-01', 'platform': 'iosxr-junos-nokia-mpls-te', 'cidr': '192.0.2.230/32', 'primary_and_secondary_lsps_enforce_strict_srlg_disjointness': True, 'rsvp_te_ero_strict_hop_validation_blocks_loose_path_hijack': True, 'igp_srlg_and_te_link_tlvs_protected_by_crypto_authentication': True, 'frr_bypass_tunnels_verify_srlg_and_bandwidth_admission_caps': True, 'srlg_constraint_violations_and_ero_reroutes_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mpls-te-srlg-ero-diversity-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('te_tunnels') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_mpls_te_srlg_ero_path_diversity_fw_auditor',
        "title": 'Enterprise MPLS-TE SRLG (Shared Risk Link Group, RFC 4202/4203) & Explicit-Path (ERO) Diversity & Hijack Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mpls-te-srlg-ero-diversity-sec/audit")
async def api_audit_fwv98a(request: Request) -> Dict[str, Any]:
    """Run Enterprise MPLS-TE SRLG (Shared Risk Link Group, RFC 4202/4203) & Explicit-Path (ERO) Diversity & Hijack Guard audit."""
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
