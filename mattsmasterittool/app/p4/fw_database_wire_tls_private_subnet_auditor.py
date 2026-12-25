"""Enterprise Database Wire-TLS, Private-Subnet & Bastion-Only Access Auditor.

Evaluates RDS/Azure SQL/Oracle/Postgres/MongoDB network perimeters for zero
public IP exposure, mandatory wire TLS 1.2+/mTLS, strict app-tier-only ingress
(no user VLAN), JIT PAM bastion-only DBA ports, and connection anomaly logging.
Aligned with PCI-DSS 4.0 Req 1.3/4.2, NIST SP 800-53 SC-7/SC-8, and HIPAA.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DB_NET = [
    ("db_cluster", "Database cluster or tier name", "text"),
    ("engine", "Database engine (Postgres, Oracle, SQL Server, RDS)", "text"),
    ("private_subnet_only", "Deployed in private subnet with zero public IP exposure", "bool"),
    ("wire_tls_enforced", "TLS 1.2+/mTLS strictly enforced on database wire protocol", "bool"),
    ("app_tier_sg_only", "Ingress restricted to explicit app-tier SG/VLAN (no user LAN)", "bool"),
    ("dba_jit_bastion_only", "DBA administrative access strictly via JIT PAM bastion", "bool"),
    ("conn_audit_to_siem", "Database firewall connection and auth logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified database network perimeter findings", "text"),
]

_DEMO_DBS = [
    {
        "db_cluster": "prod-ledger-postgres-ha",
        "engine": "PostgreSQL 16 (RDS)",
        "private_subnet_only": True,
        "wire_tls_enforced": True,
        "app_tier_sg_only": True,
        "dba_jit_bastion_only": True,
        "conn_audit_to_siem": True,
    },
    {
        "db_cluster": "legacy-reporting-mssql",
        "engine": "SQL Server Legacy",
        "private_subnet_only": False,
        "wire_tls_enforced": False,
        "app_tier_sg_only": False,
        "dba_jit_bastion_only": False,
        "conn_audit_to_siem": False,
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


def audit_db_wire_tls_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DBS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("private_subnet_only", False):
            risk += 30
            notes.append("Database cluster has public IP or internet-routable exposure")
        if not item.get("wire_tls_enforced", False):
            risk += 25
            notes.append("Cleartext database wire connections permitted (enforce TLS 1.2+/mTLS)")
        if not item.get("app_tier_sg_only", False):
            risk += 20
            notes.append("Database ports reachable from general user or flat server VLANs")
        if not item.get("dba_jit_bastion_only", False):
            risk += 15
            notes.append("Direct DBA port access bypasses JIT PAM bastion")
        if not item.get("conn_audit_to_siem", False):
            risk += 10
            notes.append("Missing database firewall connection logging to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "db_cluster": str(item.get("db_cluster", "unknown")),
            "engine": str(item.get("engine", "unknown")),
            "private_subnet_only": bool(item.get("private_subnet_only", False)),
            "wire_tls_enforced": bool(item.get("wire_tls_enforced", False)),
            "app_tier_sg_only": bool(item.get("app_tier_sg_only", False)),
            "dba_jit_bastion_only": bool(item.get("dba_jit_bastion_only", False)),
            "conn_audit_to_siem": bool(item.get("conn_audit_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_database_wire_tls_private_subnet_auditor",
        "standards": ["PCI-DSS 4.0 Req 1.3/4.2", "NIST SP 800-53 SC-7/SC-8", "HIPAA"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Database Wire-TLS & Private-Subnet Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DB Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| DB Cluster | Engine | Private Only | Wire TLS | App-Tier Only | JIT Bastion | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['db_cluster']} | {r['engine']} | "
            f"{'Yes' if r['private_subnet_only'] else 'No'} | "
            f"{'Yes' if r['wire_tls_enforced'] else 'No'} | "
            f"{'Yes' if r['app_tier_sg_only'] else 'No'} | "
            f"{'Yes' if r['dba_jit_bastion_only'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/db-wire-tls-private-subnet/audit")
async def api_audit_db_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_db_wire_tls_perimeter(body.get("items"))


@router.post("/network/db-wire-tls-private-subnet.md", response_class=PlainTextResponse)
async def md_audit_db_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_db_wire_tls_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
