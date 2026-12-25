"""Enterprise CARP (IP-Proto 112) & pfsync (IP-Proto 240) High-Availability Failover & State-Sync Isolation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_CARP_PFSYNC_HA_STATE_SYNC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['OpenBSD CARP (IP-Proto 112)', 'pfsync (IP-Proto 240)', 'NIST SP 800-53 SC-7 / CP-10', 'CIS Firewall High-Availability Benchmark']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('pfsync_state_sync_isolated_on_dedicated_direct_link_or_ipsec', 'pfsync (IP-Proto 240) state-table replication runs exclusively over a dedicated point-to-point sync interface or IPsec tunnel, never on untrusted/LAN VLANs', 'CRITICAL', 25, 'Bind pfsync to a dedicated direct-connected HA sync interface (or encrypted IPsec sync transport) and drop IP-Proto 240 on all other interfaces.'), ('carp_hmac_sha1_strong_unique_vhid_passphrases_enforced', 'Every CARP VHID uses a unique, high-entropy passphrase (20+ chars) with HMAC authentication to prevent rogue master preemption', 'CRITICAL', 25, 'Configure distinct, strong CARP passphrases per VHID and rotate them on admin offboarding or cluster rebuilds.'), ('carp_ip_proto_112_dropped_on_untrusted_and_wan_non_ha_interfaces', 'IP-Proto 112 (CARP/VRRP) advertisements are filtered with TTL=255 checks and blocked on every interface not participating in an HA VHID', 'HIGH', 20, 'Enforce TTL=255 validation and block IP-Proto 112 on all non-HA interfaces so external hosts cannot spoof CARP masters.'), ('xmlrpc_config_sync_over_tls_with_strict_peer_ip_allowlist', 'HA XMLRPC configuration synchronization runs over HTTPS/TLS with certificate validation and strict sync-peer IP allowlisting', 'HIGH', 15, 'Require HTTPS XMLRPC config sync over the dedicated HA interface with verified TLS certificates and least-privilege sync credentials.'), ('carp_master_backup_flaps_and_pfsync_drops_streamed_to_siem', 'CARP MASTER/BACKUP role transitions, demotion counter increments, and pfsync state-sync drops stream real-time alerts to SIEM', 'MEDIUM', 15, 'Forward CARP state-change syslog events and pfsync drop counters to SIEM for immediate split-brain or failover detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'fw-ha-carp-cluster-01', 'platform': 'pfsense-opnsense-openbsd-carp', 'cidr': '192.0.2.220/32', 'pfsync_state_sync_isolated_on_dedicated_direct_link_or_ipsec': True, 'carp_hmac_sha1_strong_unique_vhid_passphrases_enforced': True, 'carp_ip_proto_112_dropped_on_untrusted_and_wan_non_ha_interfaces': True, 'xmlrpc_config_sync_over_tls_with_strict_peer_ip_allowlist': True, 'carp_master_backup_flaps_and_pfsync_drops_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for carp-pfsync-ha-state-sync-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ha_clusters') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_carp_pfsync_ha_state_sync_guard_fw_auditor',
        "title": 'Enterprise CARP (IP-Proto 112) & pfsync (IP-Proto 240) High-Availability Failover & State-Sync Isolation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/carp-pfsync-ha-state-sync-sec/audit")
async def api_audit_fwv97a(request: Request) -> Dict[str, Any]:
    """Run Enterprise CARP (IP-Proto 112) & pfsync (IP-Proto 240) High-Availability Failover & State-Sync Isolation Guard audit."""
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
