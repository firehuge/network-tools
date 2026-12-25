"""Enterprise Network HSM (Thales Luna / Entrust nShield / CloudHSM) & KMIP Auditor.

Evaluates network cryptographic HSM clusters (backing ADCs, SSL-inspection
gateways, internal CAs & IPsec VPNs) for FIPS 140-3 Level 3 non-exportable
hardware keys (zero disk .pem files), mTLS KMIP 2.1 / PKCS#11 client partitions
with strict IP ACLs, M-of-N quorum dual-control admin, geo-redundant HSM HA,
and SIEM HSM-tamper/partition-auth-fail alerting.
Aligned with FIPS 140-3 Level 3, NIST SP 800-57 & OASIS KMIP 2.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_HSM = [
    ("hsm_cluster_name", "Enterprise network HSM / KMIP cryptographic key-custody cluster", "text"),
    ("hsm_platform_stack", "HSM Stack (Thales Luna 7, Entrust nShield, AWS CloudHSM + OASIS KMIP 2.1)", "text"),
    ("fips140_3_l3_non_exportable", "TLS/CA/VPN private keys stored in FIPS 140-3 Level 3 non-exportable HSM partitions", "bool"),
    ("mtls_kmip_partition_ip_acl", "KMIP 2.1 / PKCS#11 client links enforce mTLS cert pinning and strict partition IP ACLs", "bool"),
    ("m_of_n_quorum_dual_control", "M-of-N smartcard/PED quorum dual-control required for HSM admin and key-ceremony ops", "bool"),
    ("geo_redundant_hsm_ha_backup", "Geo-redundant active-active HSM HA cluster with encrypted offline backup tokens tested", "bool"),
    ("hsm_tamper_auth_fail_siem", "Physical tamper events, zeroization alerts and partition auth failures stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network HSM FIPS 140-3 & KMIP TLS-key custody findings", "text"),
]

_DEMO_HSM = [
    {
        "hsm_cluster_name": "prod-thales-luna7-kmip-adc-ca-ha",
        "hsm_platform_stack": "Thales Luna 7 FIPS 140-3 L3 HA (Non-Exportable + mTLS KMIP 2.1 + 3-of-5 Quorum)",
        "fips140_3_l3_non_exportable": True,
        "mtls_kmip_partition_ip_acl": True,
        "m_of_n_quorum_dual_control": True,
        "geo_redundant_hsm_ha_backup": True,
        "hsm_tamper_auth_fail_siem": True,
    },
    {
        "hsm_cluster_name": "legacy-disk-pem-keys-single-soft-hsm",
        "hsm_platform_stack": "Local Disk .pem Keys on ADC/FW (No FIPS HSM / Single Admin Password / No HA)",
        "fips140_3_l3_non_exportable": False,
        "mtls_kmip_partition_ip_acl": False,
        "m_of_n_quorum_dual_control": False,
        "geo_redundant_hsm_ha_backup": False,
        "hsm_tamper_auth_fail_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_net_hsm_fips1403_kmip_custody(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_HSM
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("fips140_3_l3_non_exportable", False):
            risk += 30
            notes.append("Software .pem private keys on ADC/firewall disks can be exfiltrated via memory dumps or backups")
        if not item.get("mtls_kmip_partition_ip_acl", False):
            risk += 25
            notes.append("Unrestricted KMIP/PKCS#11 network access lets rogue internal hosts request signing operations")
        if not item.get("m_of_n_quorum_dual_control", False):
            risk += 20
            notes.append("Single-person HSM administration violates dual-control separation of duties for root/TLS keys")
        if not item.get("geo_redundant_hsm_ha_backup", False):
            risk += 15
            notes.append("Single-site HSM without tested backup tokens creates a catastrophic TLS/PKI outage risk")
        if not item.get("hsm_tamper_auth_fail_siem", False):
            risk += 10
            notes.append("HSM physical tamper and partition auth-failure events not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "hsm_cluster_name": str(item.get("hsm_cluster_name", "unknown")),
            "hsm_platform_stack": str(item.get("hsm_platform_stack", "unknown")),
            "fips140_3_l3_non_exportable": bool(item.get("fips140_3_l3_non_exportable", False)),
            "mtls_kmip_partition_ip_acl": bool(item.get("mtls_kmip_partition_ip_acl", False)),
            "m_of_n_quorum_dual_control": bool(item.get("m_of_n_quorum_dual_control", False)),
            "geo_redundant_hsm_ha_backup": bool(item.get("geo_redundant_hsm_ha_backup", False)),
            "hsm_tamper_auth_fail_siem": bool(item.get("hsm_tamper_auth_fail_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_hardware_hsm_network_fips140_3_kmip_tls_key_custody_auditor",
        "standards": ["FIPS 140-3 Level 3", "NIST SP 800-57 Key Management", "OASIS KMIP 2.1"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network HSM (Thales Luna / Entrust nShield / CloudHSM) & KMIP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **HSM Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| HSM Cluster | Stack | FIPS L3 | mTLS KMIP | Quorum | Geo HA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['hsm_cluster_name']} | {r['hsm_platform_stack']} | "
            f"{'Yes' if r['fips140_3_l3_non_exportable'] else 'No'} | "
            f"{'Yes' if r['mtls_kmip_partition_ip_acl'] else 'No'} | "
            f"{'Yes' if r['m_of_n_quorum_dual_control'] else 'No'} | "
            f"{'Yes' if r['geo_redundant_hsm_ha_backup'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-hsm-fips1403-kmip-key-custody/audit")
async def api_audit_net_hsm(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_hsm_fips1403_kmip_custody(body.get("items"))


@router.post("/network/net-hsm-fips1403-kmip-key-custody.md", response_class=PlainTextResponse)
async def md_audit_net_hsm(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_hsm_fips1403_kmip_custody(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
