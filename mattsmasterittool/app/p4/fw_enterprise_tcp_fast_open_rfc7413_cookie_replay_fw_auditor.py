"""Enterprise TCP Fast-Open (TFO, RFC 7413) Cookie-Key Rotation, Replay & Middlebox-Fallback Perimeter Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_FAST_OPEN_RFC7413_COOKIE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7413 (TCP Fast Open)', 'RFC 4987 (TCP SYN Flooding Defenses)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tfo_cookie_secret_keys_rotated_periodically_across_anycast_pool', 'TCP Fast-Open (RFC 7413) server cookie-generation keys use 128-bit+ AES/SipHash secrets rotated on a <= 24-hour schedule across synchronized ADC/edge nodes', 'CRITICAL', 25, 'Automate periodic TFO cookie-key rotation across edge ADCs and reverse proxies with primary/backup key overlap.'), ('tfo_syn_data_restricted_to_idempotent_tls_clienthello_payloads', 'Edge proxies and firewalls restrict TFO SYN-data acceptance strictly to safe, idempotent payloads (such as TLS ClientHello) so replayed SYN-data cannot duplicate state-changing transactions', 'CRITICAL', 25, 'Limit TFO 0-RTT SYN-data to TLS handshakes or strictly idempotent HTTP GET requests and reject non-idempotent SYN payloads.'), ('tfo_pending_queue_capped_and_falls_back_to_syn_cookies_under_flood', 'TFO pending SYN-data queue length is strictly bounded and gracefully disables TFO in favor of RFC 4987 SYN-Cookies during volumetric SYN floods', 'HIGH', 20, 'Cap `tcp_fastopen` pending-queue limits and configure automatic SYN-Cookie fallback under flood conditions.'), ('perimeter_ngfw_inspects_syn_data_payloads_without_bypass', 'Stateful perimeter firewalls inspect payload bytes carried inside TCP SYN packets (TFO) with full IPS/App-ID parity or strip unknown TCP Option 34', 'HIGH', 15, 'Verify NGFW IPS engines inspect SYN-carried TFO payload bytes or strip TCP Option 34 on zones lacking SYN-data DPI.'), ('tfo_cookie_forgeries_and_syn_data_drops_logged_to_siem', 'Invalid TFO cookie floods, SYN-data IPS drops, and TFO queue-exhaustion fallbacks stream alerts to SIEM', 'MEDIUM', 15, 'Export TFO invalid-cookie counters and SYN-data inspection drops into SIEM for perimeter abuse visibility.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-adc-tfo-guard-01', 'platform': 'f5-bigip-panos-envoy-linux-tfo', 'cidr': '198.51.100.202/32', 'tfo_cookie_secret_keys_rotated_periodically_across_anycast_pool': True, 'tfo_syn_data_restricted_to_idempotent_tls_clienthello_payloads': True, 'tfo_pending_queue_capped_and_falls_back_to_syn_cookies_under_flood': True, 'perimeter_ngfw_inspects_syn_data_payloads_without_bypass': True, 'tfo_cookie_forgeries_and_syn_data_drops_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-fast-open-rfc7413-cookie-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tfo_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tcp_fast_open_rfc7413_cookie_replay_fw_auditor',
        "title": 'Enterprise TCP Fast-Open (TFO, RFC 7413) Cookie-Key Rotation, Replay & Middlebox-Fallback Perimeter Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-fast-open-rfc7413-cookie-sec/audit")
async def api_audit_fwv101b(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP Fast-Open (TFO, RFC 7413) Cookie-Key Rotation, Replay & Middlebox-Fallback Perimeter Guard audit."""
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
