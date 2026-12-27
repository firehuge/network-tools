"""SAP HANA 30015, IBM Db2 50000 & Teradata 1025 RDBMS Firewall Security Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AC-4, CIS Database Benchmarks, PCI-DSS 4.0 Req 1.3.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SAP_HANA_30015_DB2_50000_TERADATA_1025_RDBMS_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('HANA-01', 'SAP HANA SQL 30015 / SystemDB 30013 WAN or User-VLAN Exposure', 'critical', 'Restrict TCP 30013-30015 and HANA XS 8000/4300 strictly to SAP application-server subnets over TLS 1.2+.'), ('HANA-02', 'SAP HANA Replication 30101-30102 Cross-Zone Cleartext', 'high', 'Isolate HANA System Replication ports onto a dedicated replication VLAN with TLS encryption enabled.'), ('DB2-01', 'IBM Db2 DRDA TCP 50000 Unencrypted / Broad Subnet Access', 'critical', 'Enforce DRDA over TLS (TCP 50001) and restrict source IPs to approved application tiers.'), ('DB2-02', 'IBM Db2 HADR Replication Port Exposed Outside DB Cluster', 'high', 'Limit Db2 HADR standby replication traffic strictly to peer DB node host IPs.'), ('TD-01', 'Teradata COP1 TCP 1025 Broad Access / Cleartext Query Plane', 'high', 'Restrict Teradata TCP 1025 to BI/ETL jump subnets with TLS/IPsec encryption.'), ('RDBMS-01', 'Enterprise DB Tier Outbound Internet Egress Not Denied', 'medium', 'Block direct outbound internet egress from SAP HANA, Db2, and Teradata database subnets.')]

_BAD_PATTERNS = [
    (0, re.compile(r"(?:source\s+any|from\s+(?:untrust|any|user-vlan)).*(?:30015|30013|8443|5439|953|8081).*action\s+allow", re.I)),
    (1, re.compile(r"(?:from\s+(?:vpn-dmz|dw-zone|dns-zone|db-tier|etl-zone)\s+to\s+untrust|30101|50000|8081).*action\s+allow", re.I)),
    (2, re.compile(r"(?:50000|corp-ad|untrust.*443|8953).*action\s+allow", re.I)),
    (3, re.compile(r"(?:1025|legacy-sslvpn|etl-direct-inet|dns-egress-any|8053|9153).*action\s+allow", re.I)),
    (4, re.compile(r"(?:service\s+any\s+action\s+allow|destination\s+any\s+service\s+any\s+action\s+allow)", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "NIST SP 800-53 SC-7/SC-8/AC-4, CIS Database Benchmarks, PCI-DSS 4.0 Req 1.3",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/saphana30015-db2-50000-teradata-1025-rdbms-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("SAP HANA 30015, IBM Db2 50000 & Teradata 1025 RDBMS Firewall Security Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AC-4, CIS Database Benchmarks, PCI-DSS 4.0 Req 1.3")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/saphana30015-db2-50000-teradata-1025-rdbms-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# SAP HANA 30015, IBM Db2 50000 & Teradata 1025 RDBMS Firewall Security Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AC-4, CIS Database Benchmarks, PCI-DSS 4.0 Req 1.3", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/saphana30015-db2-50000-teradata-1025-rdbms-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
