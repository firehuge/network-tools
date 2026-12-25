"""Enterprise TLS 1.2 Extended Master Secret (EMS, RFC 7627) & Secure Renegotiation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TLS_EMS_RFC7627_RENEG_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7627 (Transport Layer Security Session Hash and Extended Master Secret Extension)', 'RFC 5746 (TLS Renegotiation Indication Extension - CVE-2009-3555)', 'FIPS 140-3 / NIST SP 800-52 Rev. 2 (Mandatory EMS for TLS 1.2)', 'NIST SP 800-53 SC-8 / SC-13']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tls12_extended_master_secret_rfc7627_required_on_all_vips', 'All TLS 1.2 load balancers, reverse proxies, and VPN portals require `Extended Master Secret` (`EMS`, RFC 7627, extension `0x0017`) per FIPS 140-3 / NIST SP 800-52r2 to block Triple-Handshake MITM attacks', 'CRITICAL', 25, 'Require `RFC 7627` Extended Master Secret (`EMS`) on all TLS 1.2 client-SSL and server-SSL profiles.'), ('insecure_tls_renegotiation_blocked_and_rfc5746_enforced', 'All TLS endpoints enforce `RFC 5746` Secure Renegotiation (`renegotiation_info` `0xff01`) and reject insecure legacy renegotiation (`CVE-2009-3555`)', 'CRITICAL', 25, 'Disable insecure TLS renegotiation and require `RFC 5746` `renegotiation_info` on all SSL/TLS profiles.'), ('client_initiated_tls12_renegotiation_disabled_against_cpu_dos', 'Client-initiated TLS 1.2 renegotiation is disabled on public VIPs to prevent asymmetric RSA/ECDHE CPU-exhaustion DoS floods', 'HIGH', 20, 'Disable client-initiated TLS 1.2 renegotiation on all public-facing ADCs and reverse proxies.'), ('tls13_preferred_with_fips_ecdhe_aead_fallback_only', 'VIPs prefer TLS 1.3 (which natively binds handshake transcripts) and restrict TLS 1.2 fallback exclusively to ECDHE + AEAD (GCM/ChaCha20) cipher suites', 'HIGH', 15, 'Prefer TLS 1.3 on all VIPs and restrict TLS 1.2 fallback strictly to FIPS-approved ECDHE + AES-GCM suites.'), ('non_ems_tls12_and_renegotiation_rejections_streamed_siem', 'Rejected non-EMS TLS 1.2 handshakes and blocked client-initiated renegotiation bursts stream telemetry to SIEM/SOC', 'MEDIUM', 15, 'Log and alert on non-EMS TLS 1.2 handshake failures and renegotiation flood attempts in SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-adc-tls-ems-01', 'platform': 'f5-bigip-panos-fortios-haproxy-nginx-envoy-citrix-adc', 'cidr': '203.0.113.283/32', 'tls12_extended_master_secret_rfc7627_required_on_all_vips': True, 'insecure_tls_renegotiation_blocked_and_rfc5746_enforced': True, 'client_initiated_tls12_renegotiation_disabled_against_cpu_dos': True, 'tls13_preferred_with_fips_ecdhe_aead_fallback_only': True, 'non_ems_tls12_and_renegotiation_rejections_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tls-ems-rfc7627-reneg-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tls_termination_vips') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tls_extended_master_secret_rfc7627_reneg_fw_auditor',
        "title": 'Enterprise TLS 1.2 Extended Master Secret (EMS, RFC 7627) & Secure Renegotiation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tls-ems-rfc7627-reneg-sec/audit")
async def api_audit_fwv118c(request: Request) -> Dict[str, Any]:
    """Run Enterprise TLS 1.2 Extended Master Secret (EMS, RFC 7627) & Secure Renegotiation Guard audit."""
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
