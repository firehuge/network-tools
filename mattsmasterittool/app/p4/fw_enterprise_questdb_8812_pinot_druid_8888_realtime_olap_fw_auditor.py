"""QuestDB 8812, Apache Pinot & Apache Druid 8888 Real-Time OLAP Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AC-4, CIS Analytics & Data-Platform Hardening.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_QUESTDB8812_PINOT_DRUID8888_REALTIME_OLAP_FW_SEC = [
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

_CHECKS = [('OLAP-01', 'QuestDB PGWire 8812 / ILP 9009 Exposed to Untrusted or User Zones', 'critical', 'Restrict QuestDB 8812/9009 strictly to authorized ingestion producers inside private analytics VLANs.'), ('OLAP-02', 'Apache Druid Router 8888 / Coordinator 8081 Exposed Broadly', 'critical', 'Restrict Druid 8888/8081/8082 strictly to authenticated BI/analytics gateway /32 IPs over TLS.'), ('OLAP-03', 'Apache Pinot Controller 9000 / Broker 8099 Exposed Without Allowlist', 'critical', 'Restrict Pinot Controller 9000 to OOB platform admins and Broker 8099 strictly to app-tier readers.'), ('OLAP-04', 'Real-Time OLAP Cluster Permitted Direct Outbound WAN Egress', 'high', 'Deny arbitrary outbound internet egress from real-time OLAP storage and broker nodes.'), ('OLAP-05', 'Unencrypted Cleartext OLAP Query/Ingest Streams Permitted Cross-Zone', 'medium', 'Enforce TLS 1.2+ on all cross-zone QuestDB, Pinot, and Druid query and ingestion traffic.'), ('OLAP-06', 'Real-Time OLAP Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all real-time OLAP allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8812|9009).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8888|druid-8081).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:pinot-9000|8099).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+olap-zone\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:8812|8888|8099)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SC-8/AC-4, CIS Analytics & Data-Platform Hardening",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/questdb8812-pinot-druid8888-realtime-olap-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("QuestDB 8812, Apache Pinot & Apache Druid 8888 Real-Time OLAP Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AC-4, CIS Analytics & Data-Platform Hardening")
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


@router.get("/network/questdb8812-pinot-druid8888-realtime-olap-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# QuestDB 8812, Apache Pinot & Apache Druid 8888 Real-Time OLAP Firewall Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AC-4, CIS Analytics & Data-Platform Hardening", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/questdb8812-pinot-druid8888-realtime-olap-fw-sec/audit")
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
