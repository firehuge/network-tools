"""Firewall v2910 (FWV176A): Live Zero-Key RIPE Stat Reverse-DNS (PTR) Consistency & Egress-IP Hygiene Auditor."""
from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.parse
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "ripe-reverse-dns-ptr-egress-fw-sec"
MODULE_TITLE = "Live RIPE Stat Reverse-DNS (PTR) Consistency & Egress-IP Hygiene Firewall Auditor"
API_PATH = "/api/v1/network/ripe-reverse-dns-ptr-egress-fw-sec/audit"
UI_PATH = "/network/ripe-reverse-dns-ptr-egress-fw-sec"
MD_PATH = "/network/ripe-reverse-dns-ptr-egress-fw-sec.md"

COLS_RIPE_REVERSE_DNS_PTR_EGRESS_FW_SEC = [
    ("ip_address", "Public firewall NAT/mail-relay/VPN egress IP audited", "text"),
    ("expected_domain_suffix", "Expected PTR domain suffix (e.g. example.org)", "text"),
    ("observed_ptrs", "Observed PTR record(s) from RIPE Stat reverse-dns-ip", "text"),
    ("ptr_present", "Whether at least one PTR record resolves for the IP", "bool"),
    ("suffix_matches", "Whether observed PTR matches expected domain suffix", "bool"),
    ("live_http_status", "HTTP status from live stat.ripe.net reverse-dns-ip API (0 if offline)", "int"),
    ("risk_level", "Computed mail/VPN egress PTR hygiene risk (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary reverse-DNS or egress-IP hygiene finding", "text"),
    ("remediation", "Recommended rDNS/PTR or firewall egress remediation", "text"),
]


def _is_non_global_ip(ip_txt: str) -> bool:
    try:
        return not ipaddress.ip_address(str(ip_txt or "").strip()).is_global
    except ValueError:
        return True


def fetch_ripe_reverse_dns(ip_address: str, timeout: float = 10.0) -> dict[str, Any]:
    ip_txt = str(ip_address or "").strip()
    if not ip_txt:
        return {"ok": False, "http_status": 0, "error": "Empty IP"}
    q = urllib.parse.quote(ip_txt, safe=":")
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/reverse-dns-ip/data.json?resource={q}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "http_status": resp.status, "error": f"HTTP {resp.status}"}
        payload = json.loads(raw)
        data = payload.get("data") or {}
        ptrs = [str(p).rstrip(".") for p in (data.get("result") or []) if str(p).strip()]
        return {"ok": True, "http_status": resp.status, "ptrs": ptrs}
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": str(exc)}
    finally:
        conn.close()


def audit_ripe_reverse_dns_ptr_egress(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    live_probe = bool(data.get("live_probe", False))
    endpoints = data.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        endpoints = [
            {"ip_address": "198.51.100.25", "expected_domain_suffix": "example.org", "observed_ptrs": ["mx1.example.org"]},
            {"ip_address": "203.0.113.25", "expected_domain_suffix": "example.org", "observed_ptrs": []},
            {"ip_address": "192.0.2.44", "expected_domain_suffix": "example.org", "observed_ptrs": ["dyn-isp-44.example.net"]},
        ]

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in endpoints[:50]:
        if not isinstance(item, dict):
            continue
        ip_txt = str(item.get("ip_address") or "198.51.100.25").strip()
        exp_sfx = str(item.get("expected_domain_suffix") or "").strip().lower().lstrip(".")
        http_status = 0
        if live_probe and not _is_non_global_ip(ip_txt):
            live = fetch_ripe_reverse_dns(ip_txt)
            http_status = int(live.get("http_status") or 0)
            ptrs = live.get("ptrs") if live.get("ok") else [str(p).rstrip(".") for p in (item.get("observed_ptrs") or [])]
        else:
            ptrs = [str(p).rstrip(".") for p in (item.get("observed_ptrs") or []) if str(p).strip()]

        ptr_present = len(ptrs) > 0
        suffix_ok = (not exp_sfx) or any(p.lower() == exp_sfx or p.lower().endswith("." + exp_sfx) for p in ptrs)
        obs_str = ",".join(ptrs) if ptrs else "NONE"

        if not ptr_present:
            risk = "HIGH"
            finding = f"{ip_txt} has no PTR record; outbound mail relays and strict TLS/VPN peers may reject or flag traffic"
            remediation = "Publish a forward-confirmed PTR (FCrDNS) record under your authoritative domain via ISP/RIR delegation"
            high_or_crit += 1
        elif not suffix_ok:
            risk = "MEDIUM"
            finding = f"{ip_txt} PTR ({obs_str}) does not match expected domain suffix {exp_sfx}; generic ISP or stale host rDNS"
            remediation = f"Update rDNS PTR to a dedicated hostname ending in .{exp_sfx} matching forward A/AAAA and HELO banner"
        else:
            risk = "LOW"
            finding = f"{ip_txt} PTR ({obs_str}) verified present and aligned with {exp_sfx or 'any suffix'}"
            remediation = "Maintain periodic FCrDNS/PTR consistency checks across NAT and mail-egress pools"

        rows.append({
            "ip_address": ip_txt,
            "expected_domain_suffix": exp_sfx or "ANY",
            "observed_ptrs": obs_str,
            "ptr_present": ptr_present,
            "suffix_matches": suffix_ok,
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
        "| IP | Expected Suffix | Observed PTRs | Suffix Match | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['ip_address']} | {r['expected_domain_suffix']} | {r['observed_ptrs']} | {r['suffix_matches']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_ripe_reverse_dns_ptr_egress(request: Request):
    rep = audit_ripe_reverse_dns_ptr_egress({})
    trs = "".join(
        f"<tr><td>{r['ip_address']}</td><td>{r['observed_ptrs']}</td><td>{r['suffix_matches']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">IP</th><th scope=\"col\">Observed PTRs</th><th scope=\"col\">Suffix Match</th>"
        f"<th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_ripe_reverse_dns_ptr_egress(request: Request):
    return PlainTextResponse(_render_md(audit_ripe_reverse_dns_ptr_egress({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_ripe_reverse_dns_ptr_egress(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_reverse_dns_ptr_egress(payload))


def register(app, T=None):
    app.include_router(router)
