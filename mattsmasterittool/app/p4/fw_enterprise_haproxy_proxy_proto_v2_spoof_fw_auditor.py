"""PROXY Protocol v2 (HAProxy TLV) Trusted-Source Spoof & Untrusted-Ingress Drop Perimeter Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HAPROXY_PROXY_PROTO_V2_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("trusted_lb_cidr_acl", "PROXY protocol listeners restricted to trusted LB CIDRs", "bool"),
    ("proxy_v2_binary_only", "PROXY protocol v2 binary header enforced (v1 disabled)", "bool"),
    ("untrusted_direct_port_blocked", "Backend accept-proxy ports unreachable from internet", "bool"),
    ("proxy_header_timeout_sec", "PROXY header read timeout (seconds)", "int"),
    ("tlv_authority_sanitized", "PROXY v2 TLV fields validated and logged to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_haproxy_proxy_proto_v2_records() -> list[dict[str, Any]]:
    return [{'device': 'nlb-back-01.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.141', 'zone': 'dmz-tier', 'trusted_lb_cidr_acl': True, 'proxy_v2_binary_only': True, 'untrusted_direct_port_blocked': True, 'proxy_header_timeout_sec': 3, 'tlv_authority_sanitized': True}, {'device': 'web-tier-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.142', 'zone': 'public-dmz', 'trusted_lb_cidr_acl': False, 'proxy_v2_binary_only': False, 'untrusted_direct_port_blocked': False, 'proxy_header_timeout_sec': 60, 'tlv_authority_sanitized': False}, {'device': 'mesh-gw-03.example.net', 'vendor': 'Envoy', 'mgmt_ip': '203.0.113.143', 'zone': 'service-edge', 'trusted_lb_cidr_acl': True, 'proxy_v2_binary_only': True, 'untrusted_direct_port_blocked': True, 'proxy_header_timeout_sec': 5, 'tlv_authority_sanitized': True}, {'device': 'adc-pool-04.example.com', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '192.0.2.144', 'zone': 'partner-tier', 'trusted_lb_cidr_acl': True, 'proxy_v2_binary_only': False, 'untrusted_direct_port_blocked': True, 'proxy_header_timeout_sec': 15, 'tlv_authority_sanitized': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("trusted_lb_cidr_acl")):
        passed += 1
    else:
        findings.append({"control": "trusted_lb_cidr_acl", "issue": "Accepting PROXY headers from untrusted sources allows full client-IP spoofing and ACL bypass", "remediation": "Enforce strict L3/L4 firewall ACLs allowing PROXY protocol ports only from trusted NLB/ALB CIDRs"})
    if bool(rec.get("proxy_v2_binary_only")):
        passed += 1
    else:
        findings.append({"control": "proxy_v2_binary_only", "issue": "Legacy ASCII PROXY v1 parsers are more prone to smuggling and ambiguous line parsing", "remediation": "Enforce PROXY protocol v2 binary framing and disable legacy v1 on internal listeners"})
    if bool(rec.get("untrusted_direct_port_blocked")):
        passed += 1
    else:
        findings.append({"control": "untrusted_direct_port_blocked", "issue": "Directly exposed accept-proxy sockets let external attackers forge arbitrary source IPs", "remediation": "Block all external routing to accept-proxy backend ports at perimeter firewalls"})
    if 1 <= rec.get("proxy_header_timeout_sec", 9999) <= 5:
        passed += 1
    else:
        findings.append({"control": "proxy_header_timeout_sec", "issue": "Missing PROXY header read timeout lets slow-connect clients exhaust backend accept queues", "remediation": "Set PROXY protocol header read timeout <= 5 seconds"})
    if bool(rec.get("tlv_authority_sanitized")):
        passed += 1
    else:
        findings.append({"control": "tlv_authority_sanitized", "issue": "Unchecked PP2_TYPE_AUTHORITY/SSL TLVs can spoof SNI or client-cert attributes downstream", "remediation": "Validate allowed PP2 TLV types and log both proxy-peer IP and forwarded client IP to SIEM"})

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


def audit_haproxy_proxy_proto_v2(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_haproxy_proxy_proto_v2_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV126B",
        "title": "PROXY Protocol v2 (HAProxy TLV) Trusted-Source Spoof & Untrusted-Ingress Drop Perimeter Firewall Auditor",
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


@router.get("/network/haproxy-proxy-proto-v2-sec", response_class=HTMLResponse)
async def page_fwv126b(request: Request) -> HTMLResponse:
    res = audit_haproxy_proxy_proto_v2()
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


@router.get("/network/haproxy-proxy-proto-v2-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv126b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_haproxy_proxy_proto_v2()))


@router.post("/api/v1/network/haproxy-proxy-proto-v2-sec/audit")
async def api_audit_fwv126b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_haproxy_proxy_proto_v2(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
