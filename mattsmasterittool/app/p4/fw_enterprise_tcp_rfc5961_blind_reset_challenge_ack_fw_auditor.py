"""Enterprise TCP Blind In-Window Reset/SYN Injection (RFC 5961) & Challenge-ACK Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_RFC5961_BLIND_RESET_ACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ["RFC 5961 (Improving TCP's Robustness to Blind In-Window Attacks)", 'CVE-2016-5696 (TCP Challenge-ACK Global Rate-Limit Side-Channel Mitigation)', 'RFC 6528 (Defending Against Sequence Number Attacks - ISN Randomization)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rfc5961_exact_seq_rst_validation_and_challenge_ack_enabled', 'Network OS TCP stacks, ADCs, and firewalls enforce RFC 5961 exact-sequence `RST` validation (responding with Challenge-ACK for in-window non-exact `RST`s) to block blind BGP/session teardowns', 'CRITICAL', 25, 'Enable RFC 5961 TCP blind-reset protection on all edge routers, firewalls, and load balancers.'), ('rfc5961_in_window_syn_and_data_injection_mitigations_active', 'Established TCP sessions enforce RFC 5961 in-window `SYN` Challenge-ACK validation and strict `ACK` window bounds (`SEG.ACK` validation) blocking blind data injection', 'CRITICAL', 25, 'Verify RFC 5961 in-window `SYN` and `ACK` bounds validation is active across all stateful firewalls and TCP endpoints.'), ('challenge_ack_global_limit_randomized_against_cve20165696', 'Challenge-ACK rate limits are high or per-connection randomized (`tcp_challenge_ack_limit` patched for CVE-2016-5696) so off-path attackers cannot infer active 4-tuples', 'HIGH', 20, 'Confirm OS/firmware patches for CVE-2016-5696 are applied and Challenge-ACK counters cannot be probed globally.'), ('cryptographic_isn_randomization_rfc6528_enforced_across_stack', 'Firewalls and ADCs enforce RFC 6528 cryptographic Initial Sequence Number (ISN) randomization and sequence-number translation on untrusted VIPs', 'HIGH', 15, 'Enable RFC 6528 cryptographic ISN randomization and firewall TCP sequence-number randomization on all external zones.'), ('blind_rst_and_out_of_window_tcp_injection_drops_logged_siem', 'Elevated Challenge-ACK bursts, blind in-window `RST`/`SYN` drops, and sequence-spoof anomalies stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Stream RFC 5961 Challenge-ACK spikes and out-of-window TCP `RST`/`SYN` drop logs into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-tcp-edge-01', 'platform': 'panos-fortios-f5-iosxe-junos-linux-freebsd', 'cidr': '203.0.113.204/32', 'rfc5961_exact_seq_rst_validation_and_challenge_ack_enabled': True, 'rfc5961_in_window_syn_and_data_injection_mitigations_active': True, 'challenge_ack_global_limit_randomized_against_cve20165696': True, 'cryptographic_isn_randomization_rfc6528_enforced_across_stack': True, 'blind_rst_and_out_of_window_tcp_injection_drops_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-rfc5961-blind-reset-ack-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tcp_edge_devices') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tcp_rfc5961_blind_reset_challenge_ack_fw_auditor',
        "title": 'Enterprise TCP Blind In-Window Reset/SYN Injection (RFC 5961) & Challenge-ACK Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-rfc5961-blind-reset-ack-sec/audit")
async def api_audit_fwv110d(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP Blind In-Window Reset/SYN Injection (RFC 5961) & Challenge-ACK Guard audit."""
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
