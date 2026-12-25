"""Enterprise BGP Add-Path (RFC 7911) & BGP-PIC Edge Path-ID Isolation & RIB-Exhaustion Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_ADDPATH_RFC7911_PIC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7911 (BGP ADD-PATH)', 'RFC 4456 (BGP Route Reflection)', 'BGP-PIC Edge Fast Convergence', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('add_path_send_bounded_to_explicit_path_count_and_policy', 'BGP Add-Path send-capability is strictly bounded (for example `send-path-limit <= 4` or `send-best-2`) so peers cannot flood N duplicate Path-IDs and exhaust RIB/FIB memory', 'CRITICAL', 25, 'Cap BGP Add-Path advertisement depth with explicit `send-path-limit` and route-policy filters instead of `send-all`.'), ('ebgp_peers_blocked_from_unauthenticated_add_path_negotiation', 'External eBGP peers do not negotiate RFC 7911 Add-Path unless explicitly allowlisted, authenticated with TCP-AO/MD5, and guarded by max-prefix limits', 'CRITICAL', 25, 'Restrict Add-Path capability negotiation to trusted iBGP Route-Reflector fabrics or explicitly contracted eBGP peers with strict max-prefix caps.'), ('bgp_pic_edge_backup_paths_validated_against_rpki_and_urpf', 'BGP-PIC Edge pre-programmed backup paths pass identical RPKI ROV and strict/loose uRPF checks as primary paths so failover cannot bypass security policy', 'HIGH', 20, 'Ensure RPKI ROV and egress/ingress security filters evaluate both primary and BGP-PIC backup paths identically.'), ('path_id_uniqueness_and_fib_ecmp_symmetry_verified_across_firewalls', 'Add-Path ECMP backup paths maintain symmetric flow affinity across active/active stateful firewalls so failover does not trigger asymmetric-TCP drops', 'HIGH', 15, 'Align Add-Path ECMP hash keys and firewall session-sync boundaries so backup-path cutovers remain stateful.'), ('add_path_rib_threshold_and_pic_cutover_events_streamed_to_siem', 'Add-Path prefix-limit warnings, Path-ID churn spikes, and BGP-PIC Edge fast-reroute cutovers stream alerts to SIEM/BMP', 'MEDIUM', 15, 'Export BGP Add-Path prefix-limit traps and PIC cutover events into SIEM and BMP collectors.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bgp-addpath-rr-01', 'platform': 'iosxr-junos-arista-frr-addpath', 'cidr': '192.0.2.240/32', 'add_path_send_bounded_to_explicit_path_count_and_policy': True, 'ebgp_peers_blocked_from_unauthenticated_add_path_negotiation': True, 'bgp_pic_edge_backup_paths_validated_against_rpki_and_urpf': True, 'path_id_uniqueness_and_fib_ecmp_symmetry_verified_across_firewalls': True, 'add_path_rib_threshold_and_pic_cutover_events_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-addpath-rfc7911-pic-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_speakers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_addpath_rfc7911_pic_path_id_fw_auditor',
        "title": 'Enterprise BGP Add-Path (RFC 7911) & BGP-PIC Edge Path-ID Isolation & RIB-Exhaustion Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-addpath-rfc7911-pic-sec/audit")
async def api_audit_fwv99a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Add-Path (RFC 7911) & BGP-PIC Edge Path-ID Isolation & RIB-Exhaustion Guard audit."""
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
