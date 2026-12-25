"""Enterprise Private LoRaWAN, LPWAN & Non-Terrestrial (NTN/Satellite) Backhaul Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_LORAWAN_LPWAN_NTN_BACKHAUL_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['LoRaWAN 1.1 Security', '3GPP Rel-17 NTN', 'NIST SP 800-213 (IoT)', 'RFC 8446 (TLS 1.3)']

_CHECKS = [('basics_station_mtls_no_udp_pf', 'LoRaWAN gateways use Basics Station mTLS over WSS/443 (legacy unencrypted UDP/1700 Semtech Packet Forwarder blocked)', 'CRITICAL', 25, 'Block unencrypted UDP/1700 packet forwarder traffic at backhaul firewalls and enforce LoRa Basics Station LNS/CUPS mutual TLS.'), ('otaa_join_server_key_split', 'LoRaWAN 1.1 OTAA with separated Join/Network/App Server root keys enforced (static ABP devices blocked)', 'CRITICAL', 25, 'Disable static ABP activation; require LoRaWAN 1.1 OTAA with hardware Secure Element root keys split between Join and Network Servers.'), ('ntn_sat_backhaul_ipsec_wrapped', 'Satellite / NTN backhaul links wrapped in FIPS IKEv2/IPsec or WireGuard tunnels with anti-replay enabled', 'HIGH', 20, 'Encapsulate all NTN/LEO/GEO satellite telemetry backhaul inside authenticated IPsec tunnels with strict replay-window protection.'), ('rogue_gateway_cert_pinned', 'Backhaul firewall and CUPS/LNS enforce per-gateway X.509 client certificate pinning and CRL/OCSP revocation', 'HIGH', 15, 'Issue unique short-lived X.509 certificates per LPWAN gateway and revoke immediately upon physical tamper or decommission.'), ('lpwan_telemetry_vrf_isolated', 'LPWAN gateway management and sensor payload egress isolated in dedicated IoT VRF with SIEM logging', 'MEDIUM', 15, 'Place LoRaWAN/NTN gateways in a non-routable IoT VRF permitting only CUPS/LNS/NTP egress and log all denied flows to SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'field-lorawan-ntn-gw-01', 'platform': 'chirpstack-basics-station', 'cidr': '192.0.2.102/32', 'basics_station_mtls_no_udp_pf': True, 'otaa_join_server_key_split': True, 'ntn_sat_backhaul_ipsec_wrapped': True, 'rogue_gateway_cert_pinned': True, 'lpwan_telemetry_vrf_isolated': True},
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
    """Evaluate target posture against enterprise firewall/network security controls."""
    records = items if isinstance(items, list) and len(items) > 0 else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_score = 0
    total_crit = 0
    total_high = 0

    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        score = 100
        findings: list[dict[str, Any]] = []
        crit_cnt = 0
        high_cnt = 0

        for field, desc, severity, weight, remediation in _CHECKS:
            passed = bool(item.get(field, False))
            if not passed:
                score = max(0, score - weight)
                if severity == "CRITICAL":
                    crit_cnt += 1
                elif severity == "HIGH":
                    high_cnt += 1
                findings.append({
                    "control": field,
                    "severity": severity,
                    "weight": weight,
                    "description": desc,
                    "remediation": remediation,
                })

        status = "PASS" if score >= 85 and crit_cnt == 0 else ("WARN" if score >= 65 and crit_cnt == 0 else "FAIL")
        total_score += score
        total_crit += crit_cnt
        total_high += high_cnt
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit_cnt,
            "high_findings": high_cnt,
            "findings": findings,
        })

    avg_score = round(total_score / max(1, len(rows)))
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "auditor": "LoRaWAN/LPWAN/NTN Backhaul Guard",
        "title": "Enterprise Private LoRaWAN, LPWAN & Non-Terrestrial (NTN/Satellite) Backhaul Firewall Auditor",
        "standards": _STANDARDS,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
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


@router.post("/api/v1/network/lorawan-lpwan-ntn-backhaul-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("lpwan_gateways") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/lorawan-lpwan-ntn-backhaul-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
