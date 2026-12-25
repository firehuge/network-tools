"""OSPFv3 IPsec Authentication & Confidentiality (RFC 4552 / RFC 7166) IPv6 Routing Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_OSPFV3_IPSEC_RFC4552_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("ospfv3_auth_enforced", "OSPFv3 IPsec (RFC 4552) or HMAC-SHA-256 (RFC 7166) enabled", "bool"),
    ("hmac_sha256_or_aead_only", "SHA-256+ / AES-GCM algorithms only (no SHA-1/MD5)", "bool"),
    ("passive_interface_default", "OSPFv3 passive-interface default enabled on host VLANs", "bool"),
    ("key_rollover_policy_active", "Scheduled OSPFv3 SA/keychain rollover configured", "bool"),
    ("ospfv3_auth_fail_siem", "OSPFv3 authentication failures and neighbor flaps alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ospfv3_ipsec_rfc4552_records() -> list[dict[str, Any]]:
    return [{'device': 'core-rtr-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.21', 'zone': 'ipv6-core', 'ospfv3_auth_enforced': True, 'hmac_sha256_or_aead_only': True, 'passive_interface_default': True, 'key_rollover_policy_active': True, 'ospfv3_auth_fail_siem': True}, {'device': 'branch-rtr-02.example.org', 'vendor': 'FRR', 'mgmt_ip': '198.51.100.22', 'zone': 'branch-wan', 'ospfv3_auth_enforced': False, 'hmac_sha256_or_aead_only': False, 'passive_interface_default': False, 'key_rollover_policy_active': False, 'ospfv3_auth_fail_siem': False}, {'device': 'dc-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.23', 'zone': 'dc-transit', 'ospfv3_auth_enforced': True, 'hmac_sha256_or_aead_only': True, 'passive_interface_default': True, 'key_rollover_policy_active': True, 'ospfv3_auth_fail_siem': True}, {'device': 'edge-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.24', 'zone': 'dmz-ospfv3', 'ospfv3_auth_enforced': True, 'hmac_sha256_or_aead_only': False, 'passive_interface_default': True, 'key_rollover_policy_active': False, 'ospfv3_auth_fail_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("ospfv3_auth_enforced")):
        passed += 1
    else:
        findings.append({"control": "ospfv3_auth_enforced", "issue": "Unauthenticated OSPFv3 lets any L2 neighbor inject spoofed IPv6 LSAs and hijack core routing", "remediation": "Enforce IPsec ESP-AES-GCM/HMAC-SHA-256 (RFC 4552) or RFC 7166 Auth Trailer on all OSPFv3 adjacencies"})
    if bool(rec.get("hmac_sha256_or_aead_only")):
        passed += 1
    else:
        findings.append({"control": "hmac_sha256_or_aead_only", "issue": "Legacy SHA-1 or null-encryption OSPFv3 SAs weaken routing-plane cryptographic integrity", "remediation": "Migrate OSPFv3 IPsec SAs and RFC 7166 keychains to HMAC-SHA-256 or AES-256-GCM"})
    if bool(rec.get("passive_interface_default")):
        passed += 1
    else:
        findings.append({"control": "passive_interface_default", "issue": "Sending OSPFv3 Hellos on user/server VLANs exposes adjacency formation to rogue hosts", "remediation": "Enable passive-interface default and explicitly un-passive only router-to-router links"})
    if bool(rec.get("key_rollover_policy_active")):
        passed += 1
    else:
        findings.append({"control": "key_rollover_policy_active", "issue": "Static never-rotated OSPFv3 SPIs/keys increase blast radius after device compromise", "remediation": "Rotate OSPFv3 IPsec SPIs or RFC 7166 keychains on a documented <= 180-day cadence"})
    if bool(rec.get("ospfv3_auth_fail_siem")):
        passed += 1
    else:
        findings.append({"control": "ospfv3_auth_fail_siem", "issue": "Silent OSPFv3 auth drops hide active IPv6 LSA spoofing attempts", "remediation": "Alert SIEM on every OSPFv3 IPsec/trailer authentication failure and unexpected adjacency drop"})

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


def audit_ospfv3_ipsec_rfc4552(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ospfv3_ipsec_rfc4552_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV129B",
        "title": "OSPFv3 IPsec Authentication & Confidentiality (RFC 4552 / RFC 7166) IPv6 Routing Auditor",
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


@router.get("/network/ospfv3-ipsec-rfc4552-sec", response_class=HTMLResponse)
async def page_fwv129b(request: Request) -> HTMLResponse:
    res = audit_ospfv3_ipsec_rfc4552()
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


@router.get("/network/ospfv3-ipsec-rfc4552-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv129b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ospfv3_ipsec_rfc4552()))


@router.post("/api/v1/network/ospfv3-ipsec-rfc4552-sec/audit")
async def api_audit_fwv129b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ospfv3_ipsec_rfc4552(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
