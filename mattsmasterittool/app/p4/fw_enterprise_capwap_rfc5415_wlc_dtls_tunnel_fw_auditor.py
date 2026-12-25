"""Enterprise Wireless Controller CAPWAP (RFC 5415) DTLS Control/Data Tunnel & AP-Join Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CAPWAP_RFC5415_WLC_DTLS_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / RFC 3849 network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['RFC 5415 (CAPWAP)', 'RFC 9147 (DTLS 1.2/1.3)', 'IEEE 802.1X', 'NIST SP 800-153']

_CHECKS = [('capwap_dtls_control_and_data_encrypted', 'CAPWAP control (UDP/5246) and data (UDP/5247) tunnels enforce DTLS 1.2+/1.3 AES-GCM encryption across untrusted WAN/branch links', 'CRITICAL', 25, 'Enable CAPWAP DTLS data encryption alongside control-plane DTLS on all remote/FlexConnect and campus AP tunnels.'), ('ap_join_lsc_pki_cert_and_allowlist_locked', 'Wireless LAN Controllers authenticate joining APs via Locally Significant Certificates (LSC) or MIC + serial/MAC allow-lists', 'CRITICAL', 25, 'Enforce LSC PKI certificates and explicit AP inventory allow-lists so rogue physical APs cannot join corporate WLCs.'), ('capwap_udp_ports_restricted_to_ap_mgmt_vlan', 'Firewall ACLs restrict CAPWAP UDP/5246-5247 strictly between dedicated AP-management subnets and WLC VIPs (blocked from user VLANs)', 'HIGH', 20, 'Isolate AP management interfaces into a dedicated VRF/VLAN with firewall policy permitting UDP/5246-5247 only to WLC management IPs.'), ('guest_ssid_anchored_to_dmz_wlc_no_rfc1918', 'Guest/BYOD CAPWAP traffic tunnels directly to an isolated DMZ anchor controller with strict RFC 1918 lateral deny rules', 'HIGH', 15, 'Terminate guest wireless CAPWAP tunnels on a DMZ anchor WLC behind a perimeter firewall with zero internal RFC 1918 reachability.'), ('rogue_ap_join_and_dtls_flap_siem_alerts', 'Rejected AP-join attempts, DTLS handshake failures, and WIPS rogue-AP detections stream alerts to central SIEM', 'MEDIUM', 15, 'Forward WLC AP-authorization denials, DTLS cipher downgrades, and rogue-AP containment alerts to SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'campus-wlc-capwap-dtls-01', 'platform': 'cisco-9800-aruba-mist-capwap', 'cidr': '198.51.100.232/32', 'capwap_dtls_control_and_data_encrypted': True, 'ap_join_lsc_pki_cert_and_allowlist_locked': True, 'capwap_udp_ports_restricted_to_ap_mgmt_vlan': True, 'guest_ssid_anchored_to_dmz_wlc_no_rfc1918': True, 'rogue_ap_join_and_dtls_flap_siem_alerts': True},
]


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against security controls."""
    records = items if isinstance(items, list) and items else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_crit = 0
    total_high = 0
    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or item.get("target_name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.0/24")
        score = 100
        crit = 0
        high = 0
        findings: list[dict[str, Any]] = []
        for key, desc, sev, penalty, rem in _CHECKS:
            passed = bool(item.get(key, False))
            if not passed:
                score = max(0, score - penalty)
                if sev == "CRITICAL":
                    crit += 1
                elif sev == "HIGH":
                    high += 1
                findings.append({
                    "control": key,
                    "severity": sev,
                    "description": desc,
                    "penalty": penalty,
                    "remediation": rem,
                })
        status = "PASS" if score >= 85 and crit == 0 else ("WARN" if score >= 65 and crit == 0 else "FAIL")
        total_crit += crit
        total_high += high
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit,
            "high_findings": high,
            "findings": findings,
        })
    avg_score = round(sum(r["score"] for r in rows) / len(rows)) if rows else 0
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "title": 'Enterprise Wireless Controller CAPWAP (RFC 5415) DTLS Control/Data Tunnel & AP-Join Firewall Auditor',
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "standards": list(_STANDARDS),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/capwap-wlc-dtls-tunnel-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("wireless_controllers") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/capwap-wlc-dtls-tunnel-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
