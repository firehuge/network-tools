"""Firewall v2880 (FWV173A): Live Zero-Key RIPE Stat Abuse-Contact Finder & Perimeter CIDR Readiness Auditor."""
from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.parse
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "ripe-abuse-contact-perimeter-fw-sec"
MODULE_TITLE = "Live RIPE Stat Abuse-Contact Finder & Perimeter CIDR Readiness Firewall Auditor"
API_PATH = "/api/v1/network/ripe-abuse-contact-perimeter-fw-sec/audit"
UI_PATH = "/network/ripe-abuse-contact-perimeter-fw-sec"
MD_PATH = "/network/ripe-abuse-contact-perimeter-fw-sec.md"

COLS_RIPE_ABUSE_CONTACT_PERIMETER_FW_SEC = [
    ("resource", "Public perimeter CIDR prefix or ASN audited", "text"),
    ("authoritative_rir", "Authoritative RIR returned by RIPE Stat", "text"),
    ("abuse_contact_count", "Number of registered RIR abuse contact emails", "int"),
    ("primary_abuse_contact", "Primary RIR abuse contact email (or NONE)", "text"),
    ("is_private_or_bogon", "Whether prefix is RFC 1918 / RFC 5737 / non-global", "bool"),
    ("live_http_status", "HTTP status from live stat.ripe.net abuse-contact-finder API (0 if offline)", "int"),
    ("risk_level", "Computed incident-response readiness risk (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary RIR abuse-contact or perimeter readiness finding", "text"),
    ("remediation", "Recommended RIR registration or perimeter egress remediation", "text"),
]


def _is_non_global_prefix(resource: str) -> bool:
    txt = str(resource or "").strip()
    try:
        net = ipaddress.ip_network(txt, strict=False)
        return not net.is_global
    except ValueError:
        return False


def fetch_ripe_abuse_contact(resource: str, timeout: float = 10.0) -> dict[str, Any]:
    res_txt = str(resource or "").strip()
    if not res_txt:
        return {"ok": False, "http_status": 0, "error": "Empty resource"}
    q = urllib.parse.quote(res_txt, safe="/:")
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/abuse-contact-finder/data.json?resource={q}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "http_status": resp.status, "error": f"HTTP {resp.status}"}
        payload = json.loads(raw)
        data = payload.get("data") or {}
        contacts = [str(c) for c in (data.get("abuse_contacts") or []) if str(c).strip()]
        return {
            "ok": True,
            "http_status": resp.status,
            "authoritative_rir": str(data.get("authoritative_rir") or "UNKNOWN"),
            "abuse_contacts": contacts,
            "latest_time": str(data.get("latest_time") or ""),
        }
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": str(exc)}
    finally:
        conn.close()


def audit_ripe_abuse_contact_perimeter(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    live_probe = bool(data.get("live_probe", False))
    resources = data.get("resources")
    if not isinstance(resources, list) or not resources:
        resources = [
            {"resource": "198.51.100.0/24", "authoritative_rir": "iana", "abuse_contacts": ["abuse@example.org"]},
            {"resource": "203.0.113.0/24", "authoritative_rir": "arin", "abuse_contacts": []},
            {"resource": "192.0.2.0/24", "authoritative_rir": "ripe", "abuse_contacts": ["noc-abuse@example.net"]},
        ]

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in resources[:50]:
        if not isinstance(item, dict):
            continue
        res_txt = str(item.get("resource") or "").strip() or "198.51.100.0/24"
        non_global = _is_non_global_prefix(res_txt)
        http_status = 0
        if live_probe and not non_global:
            live = fetch_ripe_abuse_contact(res_txt)
            http_status = int(live.get("http_status") or 0)
            rir = str(live.get("authoritative_rir") or item.get("authoritative_rir") or "UNKNOWN")
            contacts = live.get("abuse_contacts") if live.get("ok") else (item.get("abuse_contacts") or [])
        else:
            rir = str(item.get("authoritative_rir") or "UNKNOWN")
            contacts = [str(c) for c in (item.get("abuse_contacts") or []) if str(c).strip()]

        count = len(contacts)
        primary = contacts[0] if contacts else "NONE"
        if count == 0:
            risk = "HIGH"
            finding = f"{res_txt} ({rir}) has no registered RIR abuse contact; external abuse/takedown notices will bounce"
            remediation = "Publish a monitored abuse-c / ORG-ABUSE mailbox in RIR WHOIS/RDAP and link it to perimeter SOC intake"
            high_or_crit += 1
        elif non_global and live_probe:
            risk = "MEDIUM"
            finding = f"{res_txt} is non-global documentation/private space; verify it is not advertised on external NAT/BGP"
            remediation = "Filter non-global RFC 1918/5737 prefixes at perimeter egress and eBGP prefix-lists"
        else:
            risk = "LOW"
            finding = f"{res_txt} ({rir}) has {count} registered abuse contact(s) led by {primary}"
            remediation = "Keep RIR abuse-c mailbox verified quarterly with SOC alerting"

        rows.append({
            "resource": res_txt,
            "authoritative_rir": rir,
            "abuse_contact_count": count,
            "primary_abuse_contact": primary,
            "is_private_or_bogon": non_global,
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
        "total_resources": len(rows),
        "high_or_critical_count": high_or_crit,
        "posture_score": score,
        "rows": rows,
    }


def _render_md(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['title']}",
        "",
        f"- Posture score: **{report['posture_score']}/100**",
        f"- Resources audited: **{report['total_resources']}** (High/Critical: **{report['high_or_critical_count']}**)",
        "",
        "| Resource | RIR | Abuse Contacts | Primary Contact | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['resource']} | {r['authoritative_rir']} | {r['abuse_contact_count']} | {r['primary_abuse_contact']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_ripe_abuse_contact_perimeter(request: Request):
    rep = audit_ripe_abuse_contact_perimeter({})
    trs = "".join(
        f"<tr><td>{r['resource']}</td><td>{r['authoritative_rir']}</td><td>{r['primary_abuse_contact']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">Resource</th><th scope=\"col\">RIR</th><th scope=\"col\">Primary Contact</th>"
        f"<th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_ripe_abuse_contact_perimeter(request: Request):
    return PlainTextResponse(_render_md(audit_ripe_abuse_contact_perimeter({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_ripe_abuse_contact_perimeter(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_abuse_contact_perimeter(payload))


def register(app, T=None):
    app.include_router(router)
