"""DNS CDS / CDNSKEY (RFC 7344 / RFC 8078) Automated DS Rollover & Parent-Trust Hijack Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_CDS_CDNSKEY_RFC7344_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("cds_signed_by_active_ksk", "CDS/CDNSKEY RRsets signed by currently active KSK", "bool"),
    ("cds_sha256_or_384_only", "CDS digest uses SHA-256 (2) or SHA-384 (4) only", "bool"),
    ("cds_delete_record_gated", "RFC 8078 CDS/CDNSKEY delete (0 0 0 00) strictly gated", "bool"),
    ("multi_vantage_poll_verified", "Parent scanner verifies CDS across multiple vantages", "bool"),
    ("cds_cleanup_post_rollover", "Temporary CDS/CDNSKEY records audited post-rollover", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_cds_cdnskey_rfc7344_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-auth-01.example.com', 'vendor': 'BIND 9', 'mgmt_ip': '192.0.2.231', 'zone': 'ext-primary', 'cds_signed_by_active_ksk': True, 'cds_sha256_or_384_only': True, 'cds_delete_record_gated': True, 'multi_vantage_poll_verified': True, 'cds_cleanup_post_rollover': True}, {'device': 'dns-auth-02.example.org', 'vendor': 'PowerDNS', 'mgmt_ip': '198.51.100.232', 'zone': 'public-auth', 'cds_signed_by_active_ksk': False, 'cds_sha256_or_384_only': False, 'cds_delete_record_gated': False, 'multi_vantage_poll_verified': False, 'cds_cleanup_post_rollover': False}, {'device': 'dns-auth-03.example.net', 'vendor': 'Knot DNS', 'mgmt_ip': '203.0.113.233', 'zone': 'anycast-primary', 'cds_signed_by_active_ksk': True, 'cds_sha256_or_384_only': True, 'cds_delete_record_gated': True, 'multi_vantage_poll_verified': True, 'cds_cleanup_post_rollover': True}, {'device': 'dns-fw-04.example.com', 'vendor': 'Infoblox', 'mgmt_ip': '192.0.2.234', 'zone': 'partner-auth', 'cds_signed_by_active_ksk': True, 'cds_sha256_or_384_only': True, 'cds_delete_record_gated': False, 'multi_vantage_poll_verified': False, 'cds_cleanup_post_rollover': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("cds_signed_by_active_ksk")):
        passed += 1
    else:
        findings.append({"control": "cds_signed_by_active_ksk", "issue": "Accepting CDS/CDNSKEY not chained to the existing parent DS lets attackers swap trust anchors", "remediation": "Require valid RRSIG from the currently active KSK matching parent DS before honoring CDS/CDNSKEY"})
    if bool(rec.get("cds_sha256_or_384_only")):
        passed += 1
    else:
        findings.append({"control": "cds_sha256_or_384_only", "issue": "Publishing SHA-1 (digest 1) CDS records weakens DNSSEC delegation trust anchors", "remediation": "Generate CDS records using SHA-256 (2) or SHA-384 (4) and deprecate SHA-1 (1)"})
    if bool(rec.get("cds_delete_record_gated")):
        passed += 1
    else:
        findings.append({"control": "cds_delete_record_gated", "issue": "Accidental or spoofed CDS delete records strip DNSSEC protection from production domains", "remediation": "Require dual-approval change control before publishing RFC 8078 CDS/CDNSKEY delete records"})
    if bool(rec.get("multi_vantage_poll_verified")):
        passed += 1
    else:
        findings.append({"control": "multi_vantage_poll_verified", "issue": "Single-path parent CDS polling is vulnerable to transient on-path BGP/DNS spoofing", "remediation": "Use multi-vantage DNSSEC polling over TCP/DNSSEC before applying automated DS updates"})
    if bool(rec.get("cds_cleanup_post_rollover")):
        passed += 1
    else:
        findings.append({"control": "cds_cleanup_post_rollover", "issue": "Stale mismatched CDS records cause repeated registrar sync failures and alert fatigue", "remediation": "Verify CDS/CDNSKEY matches active parent DS and log every automated rollover to SIEM"})

    total = 5
    score = int(round((passed / total) * 100)) if total else 100
    if score == 100:
        risk_level = "low"
    elif score >= 80:
        risk_level = "medium"
    elif score >= 40:
        risk_level = "high"
    else:
        risk_level = "critical"
    out = dict(rec)
    out.update({
        "passed_controls": passed,
        "total_controls": total,
        "score": score,
        "risk_level": risk_level,
        "findings_count": len(findings),
        "findings": findings,
    })
    return out


def audit_dns_cds_cdnskey_rfc7344(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_cds_cdnskey_rfc7344_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV128C",
        "title": "DNS CDS / CDNSKEY (RFC 7344 / RFC 8078) Automated DS Rollover & Parent-Trust Hijack Firewall Auditor",
        "device_count": len(items),
        "average_score": avg_score,
        "critical_count": critical_count,
        "high_count": high_count,
        "items": items,
    }


def _render_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"# {result['title']}",
        "",
        f"- **Devices Audited:** {result['device_count']}",
        f"- **Average Score:** {result['average_score']}%",
        f"- **Critical / High:** {result['critical_count']} / {result['high_count']}",
        "",
        "| Device | Vendor | IP | Zone | Score | Risk | Findings |",
        "| --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for it in result["items"]:
        lines.append(
            f"| {it['device']} | {it['vendor']} | {it['mgmt_ip']} | {it['zone']} | {it['score']}% | {it['risk_level']} | {it['findings_count']} |"
        )
    return "\n".join(lines) + "\n"


@router.get("/network/dns-cds-cdnskey-rfc7344-sec", response_class=HTMLResponse)
async def page_fwv128c(request: Request) -> HTMLResponse:
    res = audit_dns_cds_cdnskey_rfc7344()
    rows = []
    for it in res["items"]:
        rows.append(
            "<tr>"
            f"<td>{it['device']}</td>"
            f"<td>{it['vendor']}</td>"
            f"<td>{it['mgmt_ip']}</td>"
            f"<td>{it['zone']}</td>"
            f"<td>{it['score']}%</td>"
            f"<td>{it['risk_level']}</td>"
            f"<td>{it['findings_count']}</td>"
            "</tr>"
        )
    html = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{res['title']}</title></head><body>"
        f"<h1>{res['title']}</h1>"
        f"<p>Devices: {res['device_count']} | Average Score: {res['average_score']}%</p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Device</th><th scope=\"col\">Vendor</th>"
        "<th scope=\"col\">IP</th><th scope=\"col\">Zone</th>"
        "<th scope=\"col\">Score</th><th scope=\"col\">Risk</th>"
        "<th scope=\"col\">Findings</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=html)


@router.get("/network/dns-cds-cdnskey-rfc7344-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv128c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_cds_cdnskey_rfc7344()))


@router.post("/api/v1/network/dns-cds-cdnskey-rfc7344-sec/audit")
async def api_audit_fwv128c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_cds_cdnskey_rfc7344(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
