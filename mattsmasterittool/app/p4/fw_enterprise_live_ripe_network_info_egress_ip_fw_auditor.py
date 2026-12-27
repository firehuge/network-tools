"""Firewall v2900 (FWV175A): Live Zero-Key RIPE Stat Network-Info Egress-IP to ASN/Prefix Verification Auditor."""
from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.parse
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "ripe-network-info-egress-ip-fw-sec"
MODULE_TITLE = "Live RIPE Stat Network-Info Egress-IP & Transit-ASN Firewall Auditor"
API_PATH = "/api/v1/network/ripe-network-info-egress-ip-fw-sec/audit"
UI_PATH = "/network/ripe-network-info-egress-ip-fw-sec"
MD_PATH = "/network/ripe-network-info-egress-ip-fw-sec.md"

COLS_RIPE_NETWORK_INFO_EGRESS_IP_FW_SEC = [
    ("ip_address", "Public firewall NAT/egress/VPN IP address audited", "text"),
    ("expected_asn", "Expected originating ASN for this egress/partner IP", "text"),
    ("observed_asns", "Originating ASN(s) returned by RIPE Stat network-info", "text"),
    ("routed_prefix", "Routed BGP prefix covering the IP address", "text"),
    ("is_non_global", "Whether IP is RFC 1918 / RFC 5737 / non-global", "bool"),
    ("live_http_status", "HTTP status from live stat.ripe.net network-info API (0 if offline)", "int"),
    ("risk_level", "Computed egress/allowlist drift risk (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary transit-ASN or routed-prefix verification finding", "text"),
    ("remediation", "Recommended firewall egress/allowlist remediation", "text"),
]


def _is_non_global_ip(ip_txt: str) -> bool:
    try:
        return not ipaddress.ip_address(str(ip_txt or "").strip()).is_global
    except ValueError:
        return True


def fetch_ripe_network_info(ip_address: str, timeout: float = 10.0) -> dict[str, Any]:
    ip_txt = str(ip_address or "").strip()
    if not ip_txt:
        return {"ok": False, "http_status": 0, "error": "Empty IP"}
    q = urllib.parse.quote(ip_txt, safe=":")
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/network-info/data.json?resource={q}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "http_status": resp.status, "error": f"HTTP {resp.status}"}
        payload = json.loads(raw)
        data = payload.get("data") or {}
        asns = [str(a) for a in (data.get("asns") or []) if str(a).strip()]
        return {
            "ok": True,
            "http_status": resp.status,
            "asns": asns,
            "prefix": str(data.get("prefix") or "UNROUTED"),
        }
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": str(exc)}
    finally:
        conn.close()


def audit_ripe_network_info_egress_ip(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    live_probe = bool(data.get("live_probe", False))
    endpoints = data.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        endpoints = [
            {"ip_address": "198.51.100.10", "expected_asn": "64512", "observed_asns": ["64512"], "prefix": "198.51.100.0/24"},
            {"ip_address": "203.0.113.20", "expected_asn": "64512", "observed_asns": ["64599"], "prefix": "203.0.113.0/24"},
            {"ip_address": "192.0.2.30", "expected_asn": "64512", "observed_asns": [], "prefix": "UNROUTED"},
        ]

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in endpoints[:50]:
        if not isinstance(item, dict):
            continue
        ip_txt = str(item.get("ip_address") or "198.51.100.10").strip()
        exp_asn = str(item.get("expected_asn") or "").strip().upper().removeprefix("AS")
        non_global = _is_non_global_ip(ip_txt)
        http_status = 0
        if live_probe and not non_global:
            live = fetch_ripe_network_info(ip_txt)
            http_status = int(live.get("http_status") or 0)
            asns = live.get("asns") if live.get("ok") else [str(a) for a in (item.get("observed_asns") or [])]
            prefix = str(live.get("prefix") or item.get("prefix") or "UNROUTED")
        else:
            asns = [str(a).strip().upper().removeprefix("AS") for a in (item.get("observed_asns") or []) if str(a).strip()]
            prefix = str(item.get("prefix") or "UNROUTED")

        obs_str = ",".join(f"AS{a}" for a in asns) if asns else "NONE"
        if not asns or prefix == "UNROUTED":
            risk = "HIGH"
            finding = f"{ip_txt} has no active BGP routed prefix/origin ASN; stale NAT/allowlist or blackholed VIP"
            remediation = "Audit perimeter firewall allowlists and NAT pools to remove unrouted or decommissioned IPs"
            high_or_crit += 1
        elif exp_asn and exp_asn not in asns:
            risk = "CRITICAL"
            finding = f"{ip_txt} ({prefix}) is originated by {obs_str} instead of expected AS{exp_asn}; transit/ownership drift"
            remediation = "Verify partner IP reassignment or BGP hijack before permitting traffic through firewall allowlists"
            high_or_crit += 1
        else:
            risk = "LOW"
            finding = f"{ip_txt} verified in routed prefix {prefix} originated by {obs_str}"
            remediation = "Maintain periodic RIPE Stat network-info allowlist drift checks"

        rows.append({
            "ip_address": ip_txt,
            "expected_asn": f"AS{exp_asn}" if exp_asn else "ANY",
            "observed_asns": obs_str,
            "routed_prefix": prefix,
            "is_non_global": non_global,
            "live_http_status": http_status,
            "risk_level": risk,
            "finding": finding,
            "remediation": remediation,
        })

    score = max(0, 100 - high_or_crit * 25)
    return {
        "module": MODULE_SLUG,
        "title": MODULE_TITLE,
        "verification_tier": "Live-tested (public / dev API)" if live_probe else "Simulated / automated tests",
        "total_endpoints": len(rows),
        "high_or_critical_count": high_or_crit,
        "posture_score": score,
        "rows": rows,
    }


def _render_md(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['title']}",
        "",
        f"- Posture score: **{report['posture_score']}/100**",
        f"- Endpoints audited: **{report['total_endpoints']}** (High/Critical: **{report['high_or_critical_count']}**)",
        "",
        "| IP | Expected ASN | Observed ASNs | Routed Prefix | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['ip_address']} | {r['expected_asn']} | {r['observed_asns']} | {r['routed_prefix']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_ripe_network_info_egress_ip(request: Request):
    rep = audit_ripe_network_info_egress_ip({})
    trs = "".join(
        f"<tr><td>{r['ip_address']}</td><td>{r['observed_asns']}</td><td>{r['routed_prefix']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">IP</th><th scope=\"col\">Observed ASNs</th><th scope=\"col\">Routed Prefix</th>"
        f"<th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_ripe_network_info_egress_ip(request: Request):
    return PlainTextResponse(_render_md(audit_ripe_network_info_egress_ip({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_ripe_network_info_egress_ip(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_network_info_egress_ip(payload))


def register(app, T=None):
    app.include_router(router)
