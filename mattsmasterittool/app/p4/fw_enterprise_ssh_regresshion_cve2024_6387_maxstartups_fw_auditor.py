"""Enterprise SSH CVE-2024-6387 (regreSSHion) & LoginGraceTime / MaxStartups Pre-Auth Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SSH_REGRESSHION_CVE2024_6387_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['CVE-2024-6387 (OpenSSH regreSSHion Pre-Auth Signal-Handler RCE)', 'OpenSSH 9.8+ PerSourcePenalties & LoginGraceTime Hardening', 'CISA / CIS SSH Pre-Authentication DoS & Brute-Force Mitigation', 'NIST SP 800-53 AC-17 / SI-2']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('openssh_patched_to_9_8p1_or_vendor_cve2024_6387_fix_verified', 'All Linux bastions, firewalls, and network appliances run OpenSSH >= `9.8p1` (or verified vendor-backported patch for `CVE-2024-6387` `regreSSHion`)', 'CRITICAL', 25, 'Patch all OpenSSH daemons on bastions and network appliances to `9.8p1+` or verified vendor `CVE-2024-6387` backports.'), ('ssh_mgmt_port_never_exposed_to_untrusted_internet_cidrs', 'Management SSH (`TCP/22`) on all firewalls, routers, switches, and bastions is isolated to OOB management VRFs / VPN / Zero-Trust access (never open to `0.0.0.0/0`)', 'CRITICAL', 25, 'Remove any public Internet exposure of management `TCP/22` and restrict SSH strictly to OOB management / VPN jump CIDRs.'), ('login_grace_time_max_auth_tries_and_max_startups_hardened', '`LoginGraceTime` (`<= 30-60s`), `MaxAuthTries` (`<= 3-4`), and `MaxStartups` (`10:30:60`) are explicitly tuned to stop pre-auth connection-slot exhaustion floods', 'HIGH', 20, 'Harden `LoginGraceTime 30`, `MaxAuthTries 3`, and `MaxStartups 10:30:60` on all SSH management daemons.'), ('per_source_penalties_or_fw_rate_limiting_active_on_pre_auth_timeouts', 'OpenSSH `PerSourcePenalties` (`9.8+`) or perimeter firewall per-source TCP/22 connection-rate limits automatically throttle repeat pre-auth timeout floods', 'HIGH', 15, 'Enable OpenSSH `PerSourcePenalties` and firewall per-source SSH new-connection rate limits.'), ('ssh_pre_auth_timeout_storms_and_maxstartups_drops_streamed_siem', 'Repeated `Timeout before authentication` storms and `MaxStartups` pre-auth drop bursts stream real-time intrusion alerts to SIEM/SOC', 'MEDIUM', 15, 'Alert SOC in SIEM on spikes in SSH pre-authentication timeouts (`CVE-2024-6387` exploit signature) and `MaxStartups` drops.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ssh-bastion-01', 'platform': 'openssh-panos-fortios-f5-pfsense-vyos-linux-bastion', 'cidr': '192.0.2.324/32', 'openssh_patched_to_9_8p1_or_vendor_cve2024_6387_fix_verified': True, 'ssh_mgmt_port_never_exposed_to_untrusted_internet_cidrs': True, 'login_grace_time_max_auth_tries_and_max_startups_hardened': True, 'per_source_penalties_or_fw_rate_limiting_active_on_pre_auth_timeouts': True, 'ssh_pre_auth_timeout_storms_and_maxstartups_drops_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ssh-regresshion-cve2024-6387-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ssh_bastion_and_appliances') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ssh_regresshion_cve2024_6387_maxstartups_fw_auditor',
        "title": 'Enterprise SSH CVE-2024-6387 (regreSSHion) & LoginGraceTime / MaxStartups Pre-Auth Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ssh-regresshion-cve2024-6387-sec/audit")
async def api_audit_fwv122d(request: Request) -> Dict[str, Any]:
    """Run Enterprise SSH CVE-2024-6387 (regreSSHion) & LoginGraceTime / MaxStartups Pre-Auth Guard audit."""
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
