"""TLS ClientHello Fragmentation & SNI-Splitting DPI-Evasion Perimeter NGFW Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_TLS_CLIENTHELLO_FRAG_SNI_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("tcp_seg_reassembly_enabled", "NGFW reassembles split TCP segments before SNI parse", "bool"),
    ("tls_record_frag_reassembled", "Multi-record fragmented TLS ClientHello reassembled", "bool"),
    ("out_of_order_hello_guarded", "Out-of-order / overlapping ClientHello segments normalized", "bool"),
    ("sni_cert_cn_san_mismatch_blocked", "SNI vs. server-cert SAN/CN domain-fronting blocked", "bool"),
    ("evasion_alert_to_siem", "TLS ClientHello evasion anomalies alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_tls_clienthello_frag_sni_records() -> list[dict[str, Any]]:
    return [{'device': 'egress-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.241', 'zone': 'corp-egress', 'tcp_seg_reassembly_enabled': True, 'tls_record_frag_reassembled': True, 'out_of_order_hello_guarded': True, 'sni_cert_cn_san_mismatch_blocked': True, 'evasion_alert_to_siem': True}, {'device': 'branch-fw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.242', 'zone': 'branch-wan', 'tcp_seg_reassembly_enabled': False, 'tls_record_frag_reassembled': False, 'out_of_order_hello_guarded': False, 'sni_cert_cn_san_mismatch_blocked': False, 'evasion_alert_to_siem': False}, {'device': 'dmz-fw-03.example.net', 'vendor': 'Cisco FTD', 'mgmt_ip': '203.0.113.243', 'zone': 'dmz-egress', 'tcp_seg_reassembly_enabled': True, 'tls_record_frag_reassembled': True, 'out_of_order_hello_guarded': True, 'sni_cert_cn_san_mismatch_blocked': True, 'evasion_alert_to_siem': True}, {'device': 'guest-fw-04.example.com', 'vendor': 'pfSense', 'mgmt_ip': '192.0.2.244', 'zone': 'guest-wan', 'tcp_seg_reassembly_enabled': True, 'tls_record_frag_reassembled': False, 'out_of_order_hello_guarded': False, 'sni_cert_cn_san_mismatch_blocked': True, 'evasion_alert_to_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("tcp_seg_reassembly_enabled")):
        passed += 1
    else:
        findings.append({"control": "tcp_seg_reassembly_enabled", "issue": "Malware splitting TLS ClientHello across 1-byte TCP segments bypasses stateless SNI URL filters", "remediation": "Enable full stateful TCP stream reassembly prior to TLS SNI and App-ID classification"})
    if bool(rec.get("tls_record_frag_reassembled")):
        passed += 1
    else:
        findings.append({"control": "tls_record_frag_reassembled", "issue": "Fragmenting ClientHello across multiple 5-byte TLS records evades naive single-record DPI", "remediation": "Enable multi-record TLS handshake reassembly on all perimeter NGFW decryption/URL profiles"})
    if bool(rec.get("out_of_order_hello_guarded")):
        passed += 1
    else:
        findings.append({"control": "out_of_order_hello_guarded", "issue": "Overlapping TCP segments with spoofed TTLs desynchronize NGFW SNI inspection from endpoints", "remediation": "Normalize overlapping TCP segments and drop anomalous low-TTL evasion packets at perimeter NGFWs"})
    if bool(rec.get("sni_cert_cn_san_mismatch_blocked")):
        passed += 1
    else:
        findings.append({"control": "sni_cert_cn_san_mismatch_blocked", "issue": "Allowing mismatched SNI and server certificate SANs enables domain-fronting C2 evasion", "remediation": "Enforce strict SNI-to-certificate SAN/CN verification on TLS inspection and URL-filtering policies"})
    if bool(rec.get("evasion_alert_to_siem")):
        passed += 1
    else:
        findings.append({"control": "evasion_alert_to_siem", "issue": "Silent pass-through of malformed ClientHello splits hides active C2 DPI-bypass tooling", "remediation": "Log and alert all TLS ClientHello fragmentation and SNI-mismatch anomalies to SIEM"})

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


def audit_tls_clienthello_frag_sni(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_tls_clienthello_frag_sni_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV128D",
        "title": "TLS ClientHello Fragmentation & SNI-Splitting DPI-Evasion Perimeter NGFW Auditor",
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


@router.get("/network/tls-clienthello-frag-sni-sec", response_class=HTMLResponse)
async def page_fwv128d(request: Request) -> HTMLResponse:
    res = audit_tls_clienthello_frag_sni()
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


@router.get("/network/tls-clienthello-frag-sni-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv128d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_tls_clienthello_frag_sni()))


@router.post("/api/v1/network/tls-clienthello-frag-sni-sec/audit")
async def api_audit_fwv128d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_tls_clienthello_frag_sni(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
