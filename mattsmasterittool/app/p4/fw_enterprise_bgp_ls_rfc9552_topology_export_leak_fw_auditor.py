"""Enterprise BGP-LS (RFC 9552) Link-State Topology-Export Authentication & Internal-Graph Leakage Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_LS_RFC9552_TOPOLOGY_EXPORT_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9552 (BGP Link-State Distribution)', 'RFC 5925 (TCP-AO)', 'RFC 9085 (BGP-LS SR Extensions)', 'NIST SP 800-53 SC-7 / AC-4']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('bgp_ls_afi16388_safi71_blocked_on_all_external_ebgp_peers', 'BGP-LS (AFI 16388 / SAFI 71) capability negotiation is strictly prohibited on all external eBGP sessions so internal IGP/TE/SR topology graphs never leak outside the AS', 'CRITICAL', 25, 'Deny AFI 16388 / SAFI 71 on every eBGP peer-group and permit BGP-LS exclusively to authenticated internal PCE/SDN collectors.'), ('bgp_ls_sessions_to_pce_collectors_authenticated_with_tcp_ao_or_ipsec', 'Internal BGP-LS feeds to PCE and SDN controllers are protected with TCP-AO (RFC 5925) or IPsec transport encryption plus explicit collector IP allowlists', 'CRITICAL', 25, 'Require TCP-AO or IPsec encryption on every BGP-LS speaker-to-controller adjacency and bind to dedicated out-of-band collector IPs.'), ('bgp_ls_export_read_only_and_bounded_by_max_nlri_limits', 'BGP-LS speakers run strictly send-only toward collectors (rejecting inbound LS NLRIs from controllers) with explicit max-NLRI caps to prevent RIB exhaustion', 'HIGH', 20, 'Apply inbound deny-all route-maps on BGP-LS collector sessions and cap maximum exported LS NLRIs per speaker.'), ('sensitive_igp_node_names_and_sr_sid_policies_filtered_by_instance_id', 'BGP-LS export filters strip unnecessary management-plane hostnames and isolate multi-tenant topologies via explicit BGP-LS Instance-IDs', 'HIGH', 15, 'Scope BGP-LS redistribution with explicit Instance-IDs and filter sensitive internal node metadata not needed by PCE path computation.'), ('unauthorized_bgpls_capability_negotiations_and_nlri_spikes_logged_to_siem', 'Any unexpected BGP-LS AFI/SAFI open attempt or sudden LS-NLRI flood streams real-time alerts to SIEM', 'MEDIUM', 15, 'Forward BGP-LS capability-mismatch logs and NLRI threshold traps into SIEM for topology-exfiltration detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bgpls-exporter-01', 'platform': 'iosxr-junos-arista-nokia-bgpls', 'cidr': '203.0.113.252/32', 'bgp_ls_afi16388_safi71_blocked_on_all_external_ebgp_peers': True, 'bgp_ls_sessions_to_pce_collectors_authenticated_with_tcp_ao_or_ipsec': True, 'bgp_ls_export_read_only_and_bounded_by_max_nlri_limits': True, 'sensitive_igp_node_names_and_sr_sid_policies_filtered_by_instance_id': True, 'unauthorized_bgpls_capability_negotiations_and_nlri_spikes_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-ls-rfc9552-topology-export-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgpls_speakers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_ls_rfc9552_topology_export_leak_fw_auditor',
        "title": 'Enterprise BGP-LS (RFC 9552) Link-State Topology-Export Authentication & Internal-Graph Leakage Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-ls-rfc9552-topology-export-sec/audit")
async def api_audit_fwv100d(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP-LS (RFC 9552) Link-State Topology-Export Authentication & Internal-Graph Leakage Guard audit."""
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
