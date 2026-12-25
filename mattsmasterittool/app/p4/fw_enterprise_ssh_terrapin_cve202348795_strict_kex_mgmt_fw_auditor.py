"""Enterprise SSH Terrapin (CVE-2023-48795) Strict-KEX & Post-Quantum Management Plane Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SSH_TERRAPIN_CVE202348795_STRICT_KEX_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['CVE-2023-48795 (SSH Terrapin Prefix-Truncation Mitigation)', 'OpenSSH Strict-KEX (`kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com`)', 'NIST FIPS 203 (ML-KEM-768 Hybrid SSH KEX `mlkem768x25519-sha256`)', 'NIST SP 800-53 SC-8 / SC-13']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('strict_kex_extension_negotiated_on_all_network_device_ssh_daemons', 'All firewall, router, switch, and ADC SSH management daemons advertise and enforce Strict-KEX (`kex-strict-s-v00@openssh.com`) mitigating CVE-2023-48795', 'CRITICAL', 25, 'Upgrade network OS images and enable SSH Strict-KEX on all firewall, router, and switch management planes.'), ('chacha20_poly1305_and_cbc_etm_disabled_on_unpatched_legacy_nodes', 'Any legacy network device not yet supporting Strict-KEX disables `chacha20-poly1305@openssh.com` and `*-cbc` + `*-etm@openssh.com` ciphers in favor of `aes256-gcm@openssh.com`', 'CRITICAL', 25, 'Restrict legacy SSH cipher suites to `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com` until Strict-KEX firmware is deployed.'), ('hybrid_post_quantum_ssh_kex_or_curve25519_sha256_enforced', 'SSH key exchange enforces NIST-aligned hybrid PQC (`mlkem768x25519-sha256` / `sntrup761x25519-sha512`) or `curve25519-sha256` / `ecdh-sha2-nistp384`, retiring `diffie-hellman-group1-sha1`', 'HIGH', 20, 'Enable hybrid PQC or modern ECDH/Curve25519 KEX and remove SHA-1 and weak DH group1/group14-sha1 algorithms.'), ('ssh_mgmt_plane_restricted_to_bastion_oob_vrf_and_hardware_keys', 'Network device SSH management is isolated to OOB management VRFs reachable only from hardened jump hosts with FIDO2/hardware-backed keys', 'HIGH', 15, 'Restrict SSH management access to bastion jump-host prefixes inside OOB management VRFs with MFA/hardware-key auth.'), ('ssh_kex_downgrade_and_terrapin_scanner_drift_streamed_siem', 'Continuous SSH KEX/cipher inventory scans and failed KEX negotiation anomalies stream alerts to SIEM/SecOps', 'MEDIUM', 15, 'Stream SSH KEX downgrade events and periodic Terrapin cipher-compliance drifts into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-fw-ssh-mgmt-01', 'platform': 'panos-fortios-iosxe-junos-f5-vyos-pfsense-openssh', 'cidr': '192.0.2.201/32', 'strict_kex_extension_negotiated_on_all_network_device_ssh_daemons': True, 'chacha20_poly1305_and_cbc_etm_disabled_on_unpatched_legacy_nodes': True, 'hybrid_post_quantum_ssh_kex_or_curve25519_sha256_enforced': True, 'ssh_mgmt_plane_restricted_to_bastion_oob_vrf_and_hardware_keys': True, 'ssh_kex_downgrade_and_terrapin_scanner_drift_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ssh-terrapin-cve202348795-strict-kex-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ssh_mgmt_devices') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ssh_terrapin_cve202348795_strict_kex_mgmt_fw_auditor',
        "title": 'Enterprise SSH Terrapin (CVE-2023-48795) Strict-KEX & Post-Quantum Management Plane Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ssh-terrapin-cve202348795-strict-kex-sec/audit")
async def api_audit_fwv110a(request: Request) -> Dict[str, Any]:
    """Run Enterprise SSH Terrapin (CVE-2023-48795) Strict-KEX & Post-Quantum Management Plane Guard audit."""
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
