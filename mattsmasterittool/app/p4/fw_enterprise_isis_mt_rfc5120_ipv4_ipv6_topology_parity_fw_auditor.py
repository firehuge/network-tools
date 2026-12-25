"""Enterprise Multi-Topology IS-IS (MT-ISIS, RFC 5120) IPv4/IPv6 Topology-Divergence & Firewall-Bypass Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ISIS_MT_RFC5120_TOPOLOGY_PARITY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5120 (M-ISIS Multi-Topology)', 'RFC 5310 (IS-IS Generic Crypto Auth)', 'RFC 5308 (IPv6 IS-IS)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv4_mt0_and_ipv6_mt2_paths_traverse_identical_firewall_chokepoints', 'IS-IS IPv4 (MT-0) and IPv6 (MT-2) topologies share aligned metrics and firewall chokepoints so IPv6 flows cannot silently route around inspection firewalls', 'CRITICAL', 25, 'Audit MT-0 and MT-2 link metrics and verify every IPv6 transit path traverses the same NGFW inspection zones as IPv4.'), ('isis_hmac_sha256_auth_covers_all_mt_tlvs_222_229_235_237', 'RFC 5310 HMAC-SHA256 cryptographic authentication protects all MT-ISIS TLVs (222, 229, 235, 237) across Level-1 and Level-2 adjacencies', 'CRITICAL', 25, 'Enforce RFC 5310 HMAC-SHA256 authentication on every IS-IS interface and LSP to prevent rogue MT-2 topology injection.'), ('adjacency_check_prevents_partial_ipv6_blackhole_on_mixed_links', 'IS-IS strict multi-topology adjacency checking prevents IPv6 traffic from being forwarded onto IPv4-only links or bypassing IPv6 ACLs', 'HIGH', 20, 'Enable MT-ISIS per-topology adjacency verification so IPv6 MT-2 only uses interfaces with verified IPv6 security policies.'), ('wide_metrics_and_overload_bit_startup_guard_enabled', 'IS-IS wide-metrics (`metric-style wide`) and BGP-converge `set-overload-bit on-startup` prevent transient blackholing during router reloads', 'HIGH', 15, 'Standardize on `metric-style wide` and configure `set-overload-bit on-startup wait-for-bgp` across all MT-ISIS core nodes.'), ('mt_isis_topology_divergence_and_lsp_auth_failures_logged_to_siem', 'MT-0 vs MT-2 adjacency mismatches, overload-bit transitions, and IS-IS TLV auth failures stream alerts to SIEM', 'MEDIUM', 15, 'Export MT-ISIS adjacency-mismatch logs and cryptographic authentication failure traps to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-mt-isis-router-01', 'platform': 'iosxr-junos-arista-nxos-isis', 'cidr': '2001:db8:207::1/128', 'ipv4_mt0_and_ipv6_mt2_paths_traverse_identical_firewall_chokepoints': True, 'isis_hmac_sha256_auth_covers_all_mt_tlvs_222_229_235_237': True, 'adjacency_check_prevents_partial_ipv6_blackhole_on_mixed_links': True, 'wide_metrics_and_overload_bit_startup_guard_enabled': True, 'mt_isis_topology_divergence_and_lsp_auth_failures_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for isis-mt-rfc5120-topology-parity-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('isis_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_isis_mt_rfc5120_ipv4_ipv6_topology_parity_fw_auditor',
        "title": 'Enterprise Multi-Topology IS-IS (MT-ISIS, RFC 5120) IPv4/IPv6 Topology-Divergence & Firewall-Bypass Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/isis-mt-rfc5120-topology-parity-sec/audit")
async def api_audit_fwv99d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Multi-Topology IS-IS (MT-ISIS, RFC 5120) IPv4/IPv6 Topology-Divergence & Firewall-Bypass Guard audit."""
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
