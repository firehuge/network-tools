"""DNS ZONEMD (RFC 8976) Zone-Digest Cryptographic Integrity & Secondary-Transfer Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_ZONEMD_RFC8976_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("zonemd_published", "RFC 8976 ZONEMD record published at zone apex", "bool"),
    ("zonemd_dnssec_signed", "ZONEMD RRset signed with DNSSEC RRSIG", "bool"),
    ("secondary_verify_enforced", "Secondary servers enforce ZONEMD verification before load", "bool"),
    ("xot_or_tsig_sha256", "AXFR/IXFR protected by XoT (RFC 9103) or TSIG SHA-256+", "bool"),
    ("sha384_or_512_digest", "ZONEMD uses SHA-384 (1) or SHA-512 (2) digest algorithm", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_zonemd_rfc8976_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-auth-01.example.com', 'vendor': 'BIND 9', 'mgmt_ip': '192.0.2.101', 'zone': 'ext-auth', 'zonemd_published': True, 'zonemd_dnssec_signed': True, 'secondary_verify_enforced': True, 'xot_or_tsig_sha256': True, 'sha384_or_512_digest': True}, {'device': 'dns-auth-02.example.org', 'vendor': 'NSD', 'mgmt_ip': '198.51.100.102', 'zone': 'dmz-secondary', 'zonemd_published': False, 'zonemd_dnssec_signed': False, 'secondary_verify_enforced': False, 'xot_or_tsig_sha256': False, 'sha384_or_512_digest': False}, {'device': 'dns-auth-03.example.net', 'vendor': 'Knot DNS', 'mgmt_ip': '203.0.113.103', 'zone': 'anycast-edge', 'zonemd_published': True, 'zonemd_dnssec_signed': True, 'secondary_verify_enforced': True, 'xot_or_tsig_sha256': True, 'sha384_or_512_digest': True}, {'device': 'dns-fw-04.example.com', 'vendor': 'Infoblox', 'mgmt_ip': '192.0.2.104', 'zone': 'partner-dns', 'zonemd_published': True, 'zonemd_dnssec_signed': False, 'secondary_verify_enforced': False, 'xot_or_tsig_sha256': True, 'sha384_or_512_digest': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("zonemd_published")):
        passed += 1
    else:
        findings.append({"control": "zonemd_published", "issue": "Zones without ZONEMD lack end-to-end cryptographic verification of full zone contents", "remediation": "Publish RFC 8976 ZONEMD SHA-384/SHA-512 digest at apex of authoritative zones"})
    if bool(rec.get("zonemd_dnssec_signed")):
        passed += 1
    else:
        findings.append({"control": "zonemd_dnssec_signed", "issue": "Unsigned ZONEMD records can be forged alongside tampered zone transfers", "remediation": "Sign ZONEMD RRsets with active zone ZSK so secondaries validate authenticity via DNSSEC"})
    if bool(rec.get("secondary_verify_enforced")):
        passed += 1
    else:
        findings.append({"control": "secondary_verify_enforced", "issue": "Secondaries ignoring ZONEMD digests will serve corrupted or MITM-altered zone files", "remediation": "Set zonemd-verify enforce on BIND 9 / Knot / NSD secondaries prior to serving transferred zones"})
    if bool(rec.get("xot_or_tsig_sha256")):
        passed += 1
    else:
        findings.append({"control": "xot_or_tsig_sha256", "issue": "Unauthenticated or MD5-signed zone transfers expose internal DNS data to interception", "remediation": "Require DNS-over-TLS XoT (RFC 9103) or HMAC-SHA256+ TSIG for all zone transfers"})
    if bool(rec.get("sha384_or_512_digest")):
        passed += 1
    else:
        findings.append({"control": "sha384_or_512_digest", "issue": "Weak or unknown digest algorithms fail RFC 8976 interoperability and cryptographic strength", "remediation": "Configure ZONEMD digest algorithm 1 (SHA-384) or 2 (SHA-512) with scheme 1 (SIMPLE)"})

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


def audit_dns_zonemd_rfc8976(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_zonemd_rfc8976_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV125C",
        "title": "DNS ZONEMD (RFC 8976) Zone-Digest Cryptographic Integrity & Secondary-Transfer Firewall Auditor",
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


@router.get("/network/dns-zonemd-rfc8976-sec", response_class=HTMLResponse)
async def page_fwv125c(request: Request) -> HTMLResponse:
    res = audit_dns_zonemd_rfc8976()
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


@router.get("/network/dns-zonemd-rfc8976-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv125c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_zonemd_rfc8976()))


@router.post("/api/v1/network/dns-zonemd-rfc8976-sec/audit")
async def api_audit_fwv125c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_zonemd_rfc8976(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
