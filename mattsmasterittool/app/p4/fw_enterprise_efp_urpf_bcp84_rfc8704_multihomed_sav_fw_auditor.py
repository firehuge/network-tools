"""Enterprise Enhanced Feasible-Path uRPF (BCP 84 / RFC 8704) & Multi-Homed SAV Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_EFP_URPF_BCP84_RFC8704_SAV_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8704 / BCP 84 (Enhanced Feasible-Path Unicast Reverse Path Forwarding)', 'RFC 3704 (Ingress Filtering for Multihomed Networks)', 'MANRS (Mutually Agreed Norms for Routing Security - Anti-Spoofing)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('efp_urpf_or_feasible_path_sav_enabled_on_multihomed_customer_links', 'Multi-homed customer and partner edge interfaces use Enhanced Feasible-Path uRPF (RFC 8704) or explicit prefix-ACL SAV instead of broken strict-mode or disabled uRPF', 'CRITICAL', 25, 'Deploy RFC 8704 Enhanced Feasible-Path uRPF (or IRR/RPKI-derived ingress source-prefix ACLs) on all multi-homed customer/partner interfaces.'), ('strict_urpf_enforced_on_single_homed_stub_and_branch_links', 'Single-homed branch, stub-LAN, and access-edge interfaces enforce strict-mode uRPF (`ip verify unicast source reachable-via rx`) with zero default-route bypass', 'CRITICAL', 25, 'Enable strict-mode uRPF without `allow-default` on all single-homed branch and customer-stub interfaces.'), ('egress_sav_blocks_spoofed_non_owned_source_prefixes_to_isps', 'Outbound ISP transit interfaces enforce egress Source-Address Validation (SAV) permitting only organization-owned PI/PA IPv4 and IPv6 source blocks', 'HIGH', 20, 'Apply outbound source-prefix ACLs on every ISP edge interface so compromised internal hosts can never emit spoofed DDoS packets.'), ('urpf_excludes_default_route_from_loose_mode_validation', 'Any loose-mode uRPF on transit links explicitly excludes `0.0.0.0/0` and `::/0` (`no allow-default`) so unrouted bogon sources are still dropped', 'HIGH', 15, 'Verify loose-mode uRPF configurations never include `allow-default` on default-carrying transit interfaces.'), ('sav_and_efp_urpf_drop_counters_streamed_to_siem', 'Per-interface uRPF/SAV drop counters and top spoofed source-prefix logs stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export uRPF and egress-SAV ACL drop counters via syslog/gNMI into SIEM for anti-spoofing verification.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'isp-edge-sav-01', 'platform': 'iosxe-xr-junos-arista-frr-panos', 'cidr': '203.0.113.191/32', 'efp_urpf_or_feasible_path_sav_enabled_on_multihomed_customer_links': True, 'strict_urpf_enforced_on_single_homed_stub_and_branch_links': True, 'egress_sav_blocks_spoofed_non_owned_source_prefixes_to_isps': True, 'urpf_excludes_default_route_from_loose_mode_validation': True, 'sav_and_efp_urpf_drop_counters_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for efp-urpf-bcp84-rfc8704-sav-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('multihomed_edge_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_efp_urpf_bcp84_rfc8704_multihomed_sav_fw_auditor',
        "title": 'Enterprise Enhanced Feasible-Path uRPF (BCP 84 / RFC 8704) & Multi-Homed SAV Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/efp-urpf-bcp84-rfc8704-sav-sec/audit")
async def api_audit_fwv109c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Enhanced Feasible-Path uRPF (BCP 84 / RFC 8704) & Multi-Homed SAV Guard audit."""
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
