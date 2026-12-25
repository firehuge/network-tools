"""Enterprise Database Proxy, Wire-Protocol TLS & SQL Firewall Perimeter Auditor.

Evaluates database network perimeters (Teleport DB Access, Imperva DAM, AWS RDS
Proxy, CyberArk) for mandatory TLS 1.3 wire encryption, zero direct user-to-DB
port access, inline SQL-firewall bulk-exfil/injection blocking, short-lived
IAM/cert DB auth, and SIEM wire-audit streaming.
Aligned with NIST SP 800-53 SC-7 / SC-8 / AU-9 and PCI-DSS v4.0.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DB_PROXY = [
    ("db_perimeter", "Database cluster or DB-proxy perimeter identifier", "text"),
    ("db_proxy_stack", "Stack (Teleport DB Access, Imperva DAM, AWS RDS Proxy, PgBouncer TLS)", "text"),
    ("wire_tls13_mandatory", "Database listeners enforce TLS 1.2+/1.3 wire encryption (zero plaintext)", "bool"),
    ("direct_user_port_blocked", "Workstations/VPNs blocked from direct TCP 5432/3306/1433/1521 (proxy only)", "bool"),
    ("sql_firewall_exfil_blocking", "Inline SQL firewall blocks anomalous bulk dumps and schema tampering", "bool"),
    ("short_lived_iam_cert_auth", "DBA access uses short-lived IAM/X.509 cert tokens instead of static DB passwords", "bool"),
    ("db_wire_audit_logs_siem", "Privileged query, failed-login and SQL-firewall block logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified database proxy & wire-TLS firewall findings", "text"),
]

_DEMO_DB_PROXY = [
    {
        "db_perimeter": "prod-pg16-finance-teleport-proxy",
        "db_proxy_stack": "Teleport DB Access + Imperva DAM + TLS 1.3",
        "wire_tls13_mandatory": True,
        "direct_user_port_blocked": True,
        "sql_firewall_exfil_blocking": True,
        "short_lived_iam_cert_auth": True,
        "db_wire_audit_logs_siem": True,
    },
    {
        "db_perimeter": "legacy-mssql-direct-1433-lan",
        "db_proxy_stack": "Direct SQL Auth on Corp Subnet (No Proxy)",
        "wire_tls13_mandatory": False,
        "direct_user_port_blocked": False,
        "sql_firewall_exfil_blocking": False,
        "short_lived_iam_cert_auth": False,
        "db_wire_audit_logs_siem": False,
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


def audit_db_proxy_wire_tls(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DB_PROXY
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("wire_tls13_mandatory", False):
            risk += 25
            notes.append("Database listener allows unencrypted plaintext wire connections")
        if not item.get("direct_user_port_blocked", False):
            risk += 25
            notes.append("User workstations/VPNs can reach raw DB ports bypassing audited DB proxy")
        if not item.get("sql_firewall_exfil_blocking", False):
            risk += 20
            notes.append("No inline SQL firewall blocking bulk table dumps or injection anomalies")
        if not item.get("short_lived_iam_cert_auth", False):
            risk += 15
            notes.append("DBAs authenticate with shared static passwords instead of short-lived IAM/certs")
        if not item.get("db_wire_audit_logs_siem", False):
            risk += 15
            notes.append("Database proxy session and SQL-firewall block logs not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "db_perimeter": str(item.get("db_perimeter", "unknown")),
            "db_proxy_stack": str(item.get("db_proxy_stack", "unknown")),
            "wire_tls13_mandatory": bool(item.get("wire_tls13_mandatory", False)),
            "direct_user_port_blocked": bool(item.get("direct_user_port_blocked", False)),
            "sql_firewall_exfil_blocking": bool(item.get("sql_firewall_exfil_blocking", False)),
            "short_lived_iam_cert_auth": bool(item.get("short_lived_iam_cert_auth", False)),
            "db_wire_audit_logs_siem": bool(item.get("db_wire_audit_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_database_proxy_wire_tls_sql_firewall_auditor",
        "standards": ["NIST SP 800-53 SC-7 / SC-8 / AU-9", "PCI-DSS v4.0.1"],
        "total_perimeters": len(results),
        "critical_perimeters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Database Proxy, Wire-Protocol TLS & SQL Firewall Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DB Perimeters Audited:** {report['total_perimeters']} ({report['critical_perimeters']} critical)",
        "",
        "| Perimeter | Stack | Wire TLS | Proxy Only | SQL FW | IAM/Cert | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['db_perimeter']} | {r['db_proxy_stack']} | "
            f"{'Yes' if r['wire_tls13_mandatory'] else 'No'} | "
            f"{'Yes' if r['direct_user_port_blocked'] else 'No'} | "
            f"{'Yes' if r['sql_firewall_exfil_blocking'] else 'No'} | "
            f"{'Yes' if r['short_lived_iam_cert_auth'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/db-proxy-wire-tls-sql-firewall/audit")
async def api_audit_db_proxy(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_db_proxy_wire_tls(body.get("items"))


@router.post("/network/db-proxy-wire-tls-sql-firewall.md", response_class=PlainTextResponse)
async def md_audit_db_proxy(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_db_proxy_wire_tls(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
