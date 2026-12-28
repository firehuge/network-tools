"""Enterprise Oracle Exadata / SAP HANA / IBM Db2 Tier-0 Database Firewall Auditor (FWV225D).

Audits firewall segmentation and transport encryption for Tier-0 enterprise database
enclaves (Oracle Exadata / RAC, SAP HANA, IBM Db2):
- TLS-encrypted SQL listeners (Oracle TCPS/2484, HANA TLS/3xx15, Db2 TLS/50001) vs cleartext
- Zero direct internet egress from database enclave VLAN
- App-tier-only source allowlist (no direct workstation/user-VLAN SQL reachability)
- Encrypted replication / Data Guard / System Replication dedicated VLAN & DBA PAM jump-host isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("engine", "Tier-0 database engine (oracle_exadata, sap_hana, ibm_db2)", "text"),
    ("tls_sql_only", "Whether cleartext SQL ports (1521/50000) are blocked in favor of TLS", "bool"),
    ("zero_internet_egress", "Whether DB enclave blocks all direct outbound internet egress", "bool"),
    ("app_tier_only_acl", "Whether only explicit app-tier IPs can reach DB listener ports", "bool"),
    ("replication_vlan_isolated", "Whether Data Guard/HANA-SR/HADR replication uses isolated encrypted VLAN", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_tier0_db(payload: dict[str, Any]) -> dict[str, Any]:
    engine = str(payload.get("engine") or "oracle_exadata").strip().lower()
    tls_sql_only = bool(payload.get("tls_sql_only", False))
    zero_internet_egress = bool(payload.get("zero_internet_egress", False))
    app_tier_only_acl = bool(payload.get("app_tier_only_acl", False))
    replication_vlan_isolated = bool(payload.get("replication_vlan_isolated", False))
    dba_pam_only = bool(payload.get("dba_pam_only", False))

    findings: list[dict[str, Any]] = []
    if not tls_sql_only:
        findings.append({
            "id": "FWV225D-001",
            "severity": "high",
            "title": "Cleartext SQL listener port open on Tier-0 database firewall",
            "detail": f"Block cleartext SQL (1521/50000) for {engine}; enforce TLS (TCPS 2484 / HANA TLS / Db2 50001).",
        })
    if not zero_internet_egress:
        findings.append({
            "id": "FWV225D-002",
            "severity": "critical",
            "title": "Tier-0 database enclave permits direct outbound internet egress",
            "detail": f"Drop all direct internet egress from {engine} VLAN to prevent C2 and bulk data exfiltration.",
        })
    if not app_tier_only_acl:
        findings.append({
            "id": "FWV225D-003",
            "severity": "critical",
            "title": "Database SQL ports reachable from user/workstation VLANs",
            "detail": f"Restrict {engine} listener access strictly to explicit middleware/application-tier source IPs.",
        })
    if not replication_vlan_isolated:
        findings.append({
            "id": "FWV225D-004",
            "severity": "high",
            "title": "Database replication traffic traverses shared unencrypted network",
            "detail": "Isolate Data Guard / HANA System Replication / Db2 HADR onto dedicated TLS/IPSec replication VLAN.",
        })
    if not dba_pam_only:
        findings.append({
            "id": "FWV225D-005",
            "severity": "medium",
            "title": "DBA administrative SSH/console access bypasses PAM jump host",
            "detail": "Restrict DBA SSH/OEM/Cockpit management strictly to recorded PAM bastion CIDR.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.exadata_sap_hana_db2_tier0_db.v1",
        "engine": engine,
        "tls_sql_only": tls_sql_only,
        "zero_internet_egress": zero_internet_egress,
        "app_tier_only_acl": app_tier_only_acl,
        "replication_vlan_isolated": replication_vlan_isolated,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/exadata-sap-hana-db2-tier0-db/audit")
async def api_audit_tier0_db(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_tier0_db(payload))


@router.get("/network/exadata-sap-hana-db2-tier0-db/report.md")
async def md_report_tier0_db(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_tier0_db({"engine": "oracle_exadata", "tls_sql_only": True, "zero_internet_egress": True, "app_tier_only_acl": True, "replication_vlan_isolated": True, "dba_pam_only": True})
    lines = [
        "# Tier-0 Enterprise Database Firewall Audit Report",
        f"- Engine: `{res['engine']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
