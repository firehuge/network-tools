"""DNS KEYTRAP (CVE-2023-50868 / RFC 4035) RRSIG Validation-Loop & DNSKEY Limit Perimeter Resolver Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_KEYTRAP_CVE202350868_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("max_rrsig_validations", "Max RRSIG validations per DNS query", "int"),
    ("max_dnskey_per_rrset", "Max DNSKEY records evaluated per RRset", "int"),
    ("nsec3_max_iterations", "Max NSEC3 hash iterations accepted (RFC 9276)", "int"),
    ("patched_keytrap_resolver", "Resolver patched for CVE-2023-50868 & CVE-2023-50387", "bool"),
    ("validation_cpu_budget_ms", "Per-query DNSSEC validation budget (ms)", "int"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_keytrap_cve202350868_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-rec-01.example.com', 'vendor': 'BIND 9', 'mgmt_ip': '192.0.2.71', 'zone': 'dmz-dns', 'max_rrsig_validations': 16, 'max_dnskey_per_rrset': 4, 'nsec3_max_iterations': 0, 'patched_keytrap_resolver': True, 'validation_cpu_budget_ms': 50}, {'device': 'dns-rec-02.example.org', 'vendor': 'Unbound', 'mgmt_ip': '198.51.100.72', 'zone': 'corp-egress', 'max_rrsig_validations': 500, 'max_dnskey_per_rrset': 64, 'nsec3_max_iterations': 2500, 'patched_keytrap_resolver': False, 'validation_cpu_budget_ms': 2000}, {'device': 'dns-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.73', 'zone': 'branch-dns', 'max_rrsig_validations': 32, 'max_dnskey_per_rrset': 8, 'nsec3_max_iterations': 50, 'patched_keytrap_resolver': True, 'validation_cpu_budget_ms': 100}, {'device': 'dns-rec-04.example.com', 'vendor': 'PowerDNS', 'mgmt_ip': '192.0.2.74', 'zone': 'partner-dns', 'max_rrsig_validations': 128, 'max_dnskey_per_rrset': 16, 'nsec3_max_iterations': 150, 'patched_keytrap_resolver': False, 'validation_cpu_budget_ms': 500}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if 1 <= rec.get("max_rrsig_validations", 9999) <= 32:
        passed += 1
    else:
        findings.append({"control": "max_rrsig_validations", "issue": "Unbounded RRSIG verification allows single-packet CVE-2023-50868 KeyTrap CPU stall", "remediation": "Cap RRSIG cryptographic validations per query to <= 32 (BIND/Unbound KeyTrap fix)"})
    if 1 <= rec.get("max_dnskey_per_rrset", 9999) <= 8:
        passed += 1
    else:
        findings.append({"control": "max_dnskey_per_rrset", "issue": "Excessive DNSKEYs per zone enable quadratic signature-verification DoS", "remediation": "Limit evaluated DNSKEYs per RRset to <= 8 and reject oversized DNSKEY responses"})
    if rec.get("nsec3_max_iterations", 9999) <= 50:
        passed += 1
    else:
        findings.append({"control": "nsec3_max_iterations", "issue": "High NSEC3 hash iteration counts amplify KeyTrap/CVE-2023-50387 validator CPU load", "remediation": "Cap accepted NSEC3 iterations to <= 50 (RFC 9276 recommends 0) and treat excess as insecure"})
    if bool(rec.get("patched_keytrap_resolver")):
        passed += 1
    else:
        findings.append({"control": "patched_keytrap_resolver", "issue": "Unpatched DNSSEC validator is vulnerable to KeyTrap single-packet denial of service", "remediation": "Upgrade BIND 9 / Unbound / PowerDNS / Knot Resolver to KeyTrap-remediated release"})
    if 1 <= rec.get("validation_cpu_budget_ms", 9999) <= 100:
        passed += 1
    else:
        findings.append({"control": "validation_cpu_budget_ms", "issue": "Missing per-query validation CPU budget lets malicious zones starve recursive threads", "remediation": "Enforce per-query DNSSEC validation timeout/budget <= 100 ms with SERVFAIL fallback"})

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


def audit_dns_keytrap_cve202350868(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_keytrap_cve202350868_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV124D",
        "title": "DNS KEYTRAP (CVE-2023-50868 / RFC 4035) RRSIG Validation-Loop & DNSKEY Limit Perimeter Resolver Auditor",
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


@router.get("/network/dns-keytrap-cve202350868-sec", response_class=HTMLResponse)
async def page_fwv124d(request: Request) -> HTMLResponse:
    res = audit_dns_keytrap_cve202350868()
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


@router.get("/network/dns-keytrap-cve202350868-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv124d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_keytrap_cve202350868()))


@router.post("/api/v1/network/dns-keytrap-cve202350868-sec/audit")
async def api_audit_fwv124d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_keytrap_cve202350868(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
