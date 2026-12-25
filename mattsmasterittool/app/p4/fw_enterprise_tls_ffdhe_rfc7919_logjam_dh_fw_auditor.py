"""TLS FFDHE (RFC 7919) Weak-DH Parameter & Logjam (CVE-2015-4000) Perimeter Proxy/VPN Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_TLS_FFDHE_RFC7919_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("min_dh_bits_2048", "Minimum DH group size enforced (bits)", "int"),
    ("rfc7919_named_groups", "RFC 7919 standardized FFDHE named groups used", "bool"),
    ("dhe_export_disabled", "Legacy DHE_EXPORT and 512/1024-bit ciphers disabled", "bool"),
    ("ecdhe_preferred", "ECDHE (X25519 / P-256 / P-384) preferred over FFDHE", "bool"),
    ("static_dh_disabled", "Static RSA/DH key exchange without PFS disabled", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_tls_ffdhe_rfc7919_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '192.0.2.171', 'zone': 'public-tls', 'min_dh_bits_2048': 3072, 'rfc7919_named_groups': True, 'dhe_export_disabled': True, 'ecdhe_preferred': True, 'static_dh_disabled': True}, {'device': 'vpn-gw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.172', 'zone': 'ssl-vpn', 'min_dh_bits_2048': 1024, 'rfc7919_named_groups': False, 'dhe_export_disabled': False, 'ecdhe_preferred': False, 'static_dh_disabled': False}, {'device': 'revproxy-03.example.net', 'vendor': 'NGINX', 'mgmt_ip': '203.0.113.173', 'zone': 'dmz-web', 'min_dh_bits_2048': 2048, 'rfc7919_named_groups': True, 'dhe_export_disabled': True, 'ecdhe_preferred': True, 'static_dh_disabled': True}, {'device': 'portal-fw-04.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.174', 'zone': 'globalprotect', 'min_dh_bits_2048': 2048, 'rfc7919_named_groups': False, 'dhe_export_disabled': True, 'ecdhe_preferred': True, 'static_dh_disabled': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if rec.get("min_dh_bits_2048", 0) >= 2048:
        passed += 1
    else:
        findings.append({"control": "min_dh_bits_2048", "issue": "Sub-2048-bit DH groups are vulnerable to Logjam (CVE-2015-4000) precomputation downgrade attacks", "remediation": "Enforce >= 2048-bit FFDHE (RFC 7919 ffdhe2048/ffdhe3072) or prefer ECDHE X25519/P-256"})
    if bool(rec.get("rfc7919_named_groups")):
        passed += 1
    else:
        findings.append({"control": "rfc7919_named_groups", "issue": "Custom unverified DH primes risk non-safe-prime or small-subgroup key-recovery flaws", "remediation": "Use IANA RFC 7919 standardized FFDHE groups (ffdhe2048/ffdhe3072) when DHE is required"})
    if bool(rec.get("dhe_export_disabled")):
        passed += 1
    else:
        findings.append({"control": "dhe_export_disabled", "issue": "Allowing DHE_EXPORT enables active MITM downgrade to 512-bit export-grade Diffie-Hellman", "remediation": "Remove all EXPORT and DHE_EXPORT cipher suites from SSL/TLS profiles"})
    if bool(rec.get("ecdhe_preferred")):
        passed += 1
    else:
        findings.append({"control": "ecdhe_preferred", "issue": "Prioritizing DHE over ECDHE increases TLS handshake CPU cost and weakens DoS resilience", "remediation": "Prefer ECDHE (X25519, secp256r1, secp384r1) ahead of any fallback FFDHE groups"})
    if bool(rec.get("static_dh_disabled")):
        passed += 1
    else:
        findings.append({"control": "static_dh_disabled", "issue": "Static key exchange lacks Perfect Forward Secrecy and exposes recorded traffic to key compromise", "remediation": "Disable static RSA and static DH key exchange; require ephemeral PFS key agreement"})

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


def audit_tls_ffdhe_rfc7919(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_tls_ffdhe_rfc7919_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV127A",
        "title": "TLS FFDHE (RFC 7919) Weak-DH Parameter & Logjam (CVE-2015-4000) Perimeter Proxy/VPN Auditor",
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


@router.get("/network/tls-ffdhe-rfc7919-sec", response_class=HTMLResponse)
async def page_fwv127a(request: Request) -> HTMLResponse:
    res = audit_tls_ffdhe_rfc7919()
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


@router.get("/network/tls-ffdhe-rfc7919-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv127a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_tls_ffdhe_rfc7919()))


@router.post("/api/v1/network/tls-ffdhe-rfc7919-sec/audit")
async def api_audit_fwv127a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_tls_ffdhe_rfc7919(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
