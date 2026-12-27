"""Firewall v2920 (FWV177A): Live Zero-Key RIPE Stat MaxMind GeoIP Country & Perimeter Geo-Fence Auditor."""
from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.parse
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "ripe-maxmind-geoip-geofence-fw-sec"
MODULE_TITLE = "Live RIPE Stat MaxMind GeoIP Country & Perimeter Geo-Fence Firewall Auditor"
API_PATH = "/api/v1/network/ripe-maxmind-geoip-geofence-fw-sec/audit"
UI_PATH = "/network/ripe-maxmind-geoip-geofence-fw-sec"
MD_PATH = "/network/ripe-maxmind-geoip-geofence-fw-sec.md"

COLS_RIPE_MAXMIND_GEOIP_GEOFENCE_FW_SEC = [
    ("ip_address", "Public firewall allowlist or partner IP audited", "text"),
    ("observed_country", "ISO-3166 country code returned by RIPE Stat MaxMind GeoLite", "text"),
    ("allowed_countries", "Comma-separated approved ISO-3166 country codes", "text"),
    ("in_sanctioned_list", "Whether observed country is on high-risk/OFAC blocklist", "bool"),
    ("policy_compliant", "Whether observed country satisfies perimeter geo-fence policy", "bool"),
    ("live_http_status", "HTTP status from live stat.ripe.net maxmind-geo-lite API (0 if offline)", "int"),
    ("risk_level", "Computed geo-fence compliance risk (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary geo-fence or country-block policy finding", "text"),
    ("remediation", "Recommended perimeter geo-blocking firewall remediation", "text"),
]

HIGH_RISK_COUNTRIES = {"KP", "IR", "SY", "CU", "RU", "BY"}


def _is_non_global_ip(ip_txt: str) -> bool:
    try:
        return not ipaddress.ip_address(str(ip_txt or "").strip()).is_global
    except ValueError:
        return True


def fetch_ripe_maxmind_geoip(ip_address: str, timeout: float = 10.0) -> dict[str, Any]:
    ip_txt = str(ip_address or "").strip()
    if not ip_txt:
        return {"ok": False, "http_status": 0, "error": "Empty IP"}
    q = urllib.parse.quote(ip_txt, safe=":")
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/maxmind-geo-lite/data.json?resource={q}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "http_status": resp.status, "error": f"HTTP {resp.status}"}
        payload = json.loads(raw)
        data = payload.get("data") or {}
        located = data.get("located_resources") or []
        country = "UNKNOWN"
        city = ""
        if located and isinstance(located[0], dict):
            locs = located[0].get("locations") or []
            if locs and isinstance(locs[0], dict):
                country = str(locs[0].get("country") or "UNKNOWN").upper()
                city = str(locs[0].get("city") or "")
        return {"ok": True, "http_status": resp.status, "country": country, "city": city}
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": str(exc)}
    finally:
        conn.close()


def audit_ripe_maxmind_geoip_geofence(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    live_probe = bool(data.get("live_probe", False))
    default_allowed = [str(c).upper() for c in (data.get("allowed_countries") or ["US", "CA", "GB"])]
    endpoints = data.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        endpoints = [
            {"ip_address": "198.51.100.10", "observed_country": "US", "allowed_countries": ["US", "CA"]},
            {"ip_address": "203.0.113.55", "observed_country": "KP", "allowed_countries": ["US", "CA"]},
            {"ip_address": "192.0.2.88", "observed_country": "DE", "allowed_countries": ["US", "CA"]},
        ]

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in endpoints[:50]:
        if not isinstance(item, dict):
            continue
        ip_txt = str(item.get("ip_address") or "198.51.100.10").strip()
        allowed = [str(c).upper() for c in (item.get("allowed_countries") or default_allowed)]
        http_status = 0
        if live_probe and not _is_non_global_ip(ip_txt):
            live = fetch_ripe_maxmind_geoip(ip_txt)
            http_status = int(live.get("http_status") or 0)
            country = str(live.get("country") or item.get("observed_country") or "UNKNOWN").upper()
        else:
            country = str(item.get("observed_country") or "UNKNOWN").upper()

        sanctioned = country in HIGH_RISK_COUNTRIES
        compliant = (not sanctioned) and (country in allowed)

        if sanctioned:
            risk = "CRITICAL"
            finding = f"{ip_txt} geolocates to high-risk/sanctioned country {country}; violates perimeter OFAC/geo-block policy"
            remediation = f"Immediately revoke allowlist rule for {ip_txt} and enforce perimeter geo-IP block for {country}"
            high_or_crit += 1
        elif not compliant:
            risk = "HIGH"
            finding = f"{ip_txt} geolocates to {country}, outside approved geo-fence ({','.join(allowed)})"
            remediation = "Verify partner/SaaS regional residency or restrict firewall rule to approved country GeoIP objects"
            high_or_crit += 1
        else:
            risk = "LOW"
            finding = f"{ip_txt} ({country}) complies with approved perimeter geo-fence ({','.join(allowed)})"
            remediation = "Maintain periodic GeoIP database refresh and allowlist geo-fence audits"

        rows.append({
            "ip_address": ip_txt,
            "observed_country": country,
            "allowed_countries": ",".join(allowed),
            "in_sanctioned_list": sanctioned,
            "policy_compliant": compliant,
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
        "| IP | Country | Allowed | Sanctioned | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['ip_address']} | {r['observed_country']} | {r['allowed_countries']} | {r['in_sanctioned_list']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_ripe_maxmind_geoip_geofence(request: Request):
    rep = audit_ripe_maxmind_geoip_geofence({})
    trs = "".join(
        f"<tr><td>{r['ip_address']}</td><td>{r['observed_country']}</td><td>{r['allowed_countries']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">IP</th><th scope=\"col\">Country</th><th scope=\"col\">Allowed</th>"
        f"<th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_ripe_maxmind_geoip_geofence(request: Request):
    return PlainTextResponse(_render_md(audit_ripe_maxmind_geoip_geofence({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_ripe_maxmind_geoip_geofence(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_maxmind_geoip_geofence(payload))


def register(app, T=None):
    app.include_router(router)
