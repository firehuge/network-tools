"""Enterprise TLS Session-Ticket Key (STEK) Rotation (RFC 5077 / RFC 8446) & Forward-Secrecy Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TLS_SESSION_TICKET_STEK_RFC5077_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8446 (The Transport Layer Security TLS Protocol Version 1.3 Section 4.6.1)', 'RFC 5077 (TLS Session Resumption without Server-Side State)', 'NIST SP 800-52 Rev 2 (Guidelines for TLS Implementations)', 'NSA / CISA TLS Inspection & Forward-Secrecy Guidance']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tls_session_ticket_keys_rotated_at_least_every_24_hours', 'TLS Session Ticket Encryption Keys (STEKs) rotate automatically on a short cadence (<= 24h) and are never left static across restarts to preserve Perfect Forward Secrecy', 'CRITICAL', 25, 'Configure automated STEK rotation (<= 24h, ideally 1-6h) with secure in-memory zeroization of expired ticket keys on all TLS VIPs/proxies.'), ('tls13_psk_dhe_ke_enforced_for_resumed_session_pfs', 'TLS 1.3 session resumption enforces `psk_dhe_ke` (ephemeral ECDHE alongside PSK) so resumed sessions retain forward secrecy', 'CRITICAL', 25, 'Require `psk_dhe_ke` for TLS 1.3 session resumption and disable pure `psk_ke` non-PFS resumption modes.'), ('session_ticket_lifetime_capped_and_single_use_tickets_issued', 'TLS session ticket lifetimes are capped (<= 1-24h, well below RFC 8446 7-day max) and single-use tickets prevent cross-connection client tracking', 'HIGH', 20, 'Cap TLS session ticket lifetime hints and enable single-use ticket issuance on external ADCs and reverse proxies.'), ('stek_sync_across_ha_cluster_uses_encrypted_m_tls_channel', 'When STEKs are synchronized across active-active ADC/proxy nodes, sync runs exclusively over an authenticated mTLS/encrypted HA channel (never plaintext or disk)', 'HIGH', 15, 'Sync STEK ring buffers only in RAM over encrypted HA/mTLS channels and never persist STEK material to unencrypted config backups.'), ('stek_rotation_failures_and_resumption_anomalies_logged_siem', 'Failed STEK rotations, stale ticket-key age > 24h, and abnormal TLS resumption-replay bursts stream alerts to SIEM', 'MEDIUM', 15, 'Monitor STEK age metrics and TLS ticket-decryption failure spikes in SIEM/observability dashboards.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-adc-tls-01', 'platform': 'f5-nginx-haproxy-panos-fortios-envoy', 'cidr': '203.0.113.181/32', 'tls_session_ticket_keys_rotated_at_least_every_24_hours': True, 'tls13_psk_dhe_ke_enforced_for_resumed_session_pfs': True, 'session_ticket_lifetime_capped_and_single_use_tickets_issued': True, 'stek_sync_across_ha_cluster_uses_encrypted_m_tls_channel': True, 'stek_rotation_failures_and_resumption_anomalies_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tls-session-ticket-stek-rfc5077-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tls_proxies') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tls_session_ticket_stek_rfc5077_pfs_fw_auditor',
        "title": 'Enterprise TLS Session-Ticket Key (STEK) Rotation (RFC 5077 / RFC 8446) & Forward-Secrecy Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tls-session-ticket-stek-rfc5077-sec/audit")
async def api_audit_fwv108c(request: Request) -> Dict[str, Any]:
    """Run Enterprise TLS Session-Ticket Key (STEK) Rotation (RFC 5077 / RFC 8446) & Forward-Secrecy Guard audit."""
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
