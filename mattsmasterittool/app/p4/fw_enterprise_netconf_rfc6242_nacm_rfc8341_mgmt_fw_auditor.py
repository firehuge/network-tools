"""NETCONF over SSH (RFC 6242) & NACM (RFC 8341) Management-Plane Access-Control Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_NETCONF_RFC6242_NACM_RFC8341_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("netconf_oob_vrf_scoped", "NETCONF TCP 830 (RFC 6242) restricted to dedicated OOB management VRF", "bool"),
    ("nacm_default_deny_write", "RFC 8341 NACM write-default and exec-default set to deny", "bool"),
    ("ssh_pubkey_only_kex_hardened", "NETCONF SSH transport enforces public-key auth & modern KEX/ciphers", "bool"),
    ("confirmed_commit_rollback_enabled", "NETCONF :confirmed-commit capability enforced for automated changes", "bool"),
    ("netconf_rpc_audit_siem", "NETCONF edit-config, copy-config & NACM denials streamed to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_netconf_rfc6242_nacm_rfc8341_records() -> list[dict[str, Any]]:
    return [{'device': 'core-rtr-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.51', 'zone': 'oob-mgmt', 'netconf_oob_vrf_scoped': True, 'nacm_default_deny_write': True, 'ssh_pubkey_only_kex_hardened': True, 'confirmed_commit_rollback_enabled': True, 'netconf_rpc_audit_siem': True}, {'device': 'wan-rtr-02.example.org', 'vendor': 'Juniper Junos', 'mgmt_ip': '198.51.100.52', 'zone': 'inband-wan', 'netconf_oob_vrf_scoped': False, 'nacm_default_deny_write': False, 'ssh_pubkey_only_kex_hardened': False, 'confirmed_commit_rollback_enabled': False, 'netconf_rpc_audit_siem': False}, {'device': 'edge-rtr-03.example.net', 'vendor': 'Arista EOS', 'mgmt_ip': '203.0.113.53', 'zone': 'oob-mgmt', 'netconf_oob_vrf_scoped': True, 'nacm_default_deny_write': True, 'ssh_pubkey_only_kex_hardened': True, 'confirmed_commit_rollback_enabled': True, 'netconf_rpc_audit_siem': True}, {'device': 'branch-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.54', 'zone': 'branch-oob', 'netconf_oob_vrf_scoped': True, 'nacm_default_deny_write': False, 'ssh_pubkey_only_kex_hardened': True, 'confirmed_commit_rollback_enabled': False, 'netconf_rpc_audit_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("netconf_oob_vrf_scoped")):
        passed += 1
    else:
        findings.append({"control": "netconf_oob_vrf_scoped", "issue": "Exposing NETCONF TCP 830 on transit/in-band interfaces allows remote XML-RPC config tampering", "remediation": "Bind NETCONF TCP 830 exclusively to the OOB management VRF and bastion automation prefixes"})
    if bool(rec.get("nacm_default_deny_write")):
        passed += 1
    else:
        findings.append({"control": "nacm_default_deny_write", "issue": "Without NACM default-deny, any authenticated read-only NETCONF user can mutate running config", "remediation": "Set NACM write-default=deny and exec-default=deny with explicit least-privilege rule lists"})
    if bool(rec.get("ssh_pubkey_only_kex_hardened")):
        passed += 1
    else:
        findings.append({"control": "ssh_pubkey_only_kex_hardened", "issue": "Password-only NETCONF SSH with weak SHA-1 KEX exposes network automation credentials", "remediation": "Require SSH public-key authentication and modern AEAD/Curve25519 ciphers on TCP 830"})
    if bool(rec.get("confirmed_commit_rollback_enabled")):
        passed += 1
    else:
        findings.append({"control": "confirmed_commit_rollback_enabled", "issue": "Direct running-datastore edits without confirmed-commit risk permanent management lockouts", "remediation": "Use candidate datastore with RFC 6241 confirmed-commit rollback timers for automation"})
    if bool(rec.get("netconf_rpc_audit_siem")):
        passed += 1
    else:
        findings.append({"control": "netconf_rpc_audit_siem", "issue": "Unlogged NETCONF RPC mutations hide stealthy persistence on border routers", "remediation": "Stream all NETCONF edit-config/commit events and NACM access denials to SIEM"})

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


def audit_netconf_rfc6242_nacm_rfc8341(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_netconf_rfc6242_nacm_rfc8341_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV136A",
        "title": "NETCONF over SSH (RFC 6242) & NACM (RFC 8341) Management-Plane Access-Control Firewall Auditor",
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


@router.get("/network/netconf-rfc6242-nacm-rfc8341-sec", response_class=HTMLResponse)
async def page_fwv136a(request: Request) -> HTMLResponse:
    res = audit_netconf_rfc6242_nacm_rfc8341()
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


@router.get("/network/netconf-rfc6242-nacm-rfc8341-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv136a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_netconf_rfc6242_nacm_rfc8341()))


@router.post("/api/v1/network/netconf-rfc6242-nacm-rfc8341-sec/audit")
async def api_audit_fwv136a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_netconf_rfc6242_nacm_rfc8341(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
