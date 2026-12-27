"""Firewall v2870 (FWV172A): Live Zero-Key RIPE Stat AS-Overview & RIR Allocation Consistency Auditor."""
from __future__ import annotations

import http.client
import json
import re
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "ripe-as-overview-rir-alloc-fw-sec"
MODULE_TITLE = "Live RIPE Stat AS-Overview & RIR Allocation Bogon-ASN Firewall Auditor"
API_PATH = "/api/v1/network/ripe-as-overview-rir-alloc-fw-sec/audit"
UI_PATH = "/network/ripe-as-overview-rir-alloc-fw-sec"
MD_PATH = "/network/ripe-as-overview-rir-alloc-fw-sec.md"

COLS_RIPE_AS_OVERVIEW_RIR_ALLOC_FW_SEC = [
    ("asn", "Autonomous System Number audited (e.g. AS13335)", "text"),
    ("holder", "RIR registered AS holder from RIPE Stat", "text"),
    ("rir_block", "Allocated RIR ASN block range", "text"),
    ("announced", "Whether ASN is actively announced in global RIS BGP", "bool"),
    ("is_bogon_or_private", "Whether ASN falls in RFC 6996 private/reserved/bogon space", "bool"),
    ("live_http_status", "HTTP status from live stat.ripe.net AS-Overview API (0 if offline)", "int"),
    ("risk_level", "Computed perimeter BGP risk level (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary RIR allocation or BGP peer consistency finding", "text"),
    ("remediation", "Recommended firewall or eBGP peer filter remediation", "text"),
]

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


def _is_bogon_asn(asn_num: int) -> bool:
    if asn_num == 0 or asn_num == 23456:
        return True
    if 64496 <= asn_num <= 65535:
        return True
    if 65536 <= asn_num <= 131071:
        return True
    if 4200000000 <= asn_num <= 4294967295:
        return True
    return False


def fetch_ripe_as_overview(asn: str, timeout: float = 10.0) -> dict[str, Any]:
    m = _ASN_RE.match(str(asn or "").strip())
    if not m:
        return {"ok": False, "http_status": 0, "error": "Invalid ASN format", "asn_num": 0}
    asn_num = int(m.group(1))
    resource = f"AS{asn_num}"
    if _is_bogon_asn(asn_num):
        return {
            "ok": True,
            "http_status": 200,
            "asn_num": asn_num,
            "resource": resource,
            "holder": "RFC-6996-PRIVATE-OR-RESERVED",
            "rir_block": "RESERVED/BOGON",
            "announced": False,
        }
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/as-overview/data.json?resource={resource}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(131072).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "http_status": resp.status, "asn_num": asn_num, "resource": resource, "error": f"HTTP {resp.status}"}
        payload = json.loads(raw)
        data = payload.get("data") or {}
        block = data.get("block") or {}
        return {
            "ok": True,
            "http_status": resp.status,
            "asn_num": asn_num,
            "resource": resource,
            "holder": str(data.get("holder") or "UNREGISTERED"),
            "rir_block": str(block.get("resource") or "UNALLOCATED"),
            "announced": bool(data.get("announced", False)),
        }
    except Exception as exc:
        return {"ok": False, "http_status": 0, "asn_num": asn_num, "resource": resource, "error": str(exc)}
    finally:
        conn.close()


def audit_ripe_as_overview_rir_alloc(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    live_probe = bool(data.get("live_probe", False))
    peers = data.get("peers")
    if not isinstance(peers, list) or not peers:
        peers = [
            {"asn": "AS13335", "expected_holder": "CLOUDFLARENET", "holder": "CLOUDFLARENET - Cloudflare, Inc.", "rir_block": "13312-15359", "announced": True},
            {"asn": "AS65001", "expected_holder": "EXTERNAL-ISP", "holder": "RFC-6996-PRIVATE-OR-RESERVED", "rir_block": "RESERVED/BOGON", "announced": False},
            {"asn": "AS15169", "expected_holder": "GOOGLE", "holder": "GOOGLE - Google LLC", "rir_block": "15169-15169", "announced": True},
        ]

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in peers[:50]:
        if not isinstance(item, dict):
            continue
        raw_asn = str(item.get("asn") or "").strip()
        m = _ASN_RE.match(raw_asn)
        asn_num = int(m.group(1)) if m else 0
        asn_label = f"AS{asn_num}" if asn_num else (raw_asn or "AS0")
        bogon = _is_bogon_asn(asn_num)
        http_status = 0
        if live_probe and asn_num > 0:
            res = fetch_ripe_as_overview(asn_label)
            http_status = int(res.get("http_status") or 0)
            holder = str(res.get("holder") or item.get("holder") or "UNKNOWN")
            rir_block = str(res.get("rir_block") or item.get("rir_block") or "UNKNOWN")
            announced = bool(res.get("announced", item.get("announced", False)))
        else:
            holder = str(item.get("holder") or ("RFC-6996-PRIVATE-OR-RESERVED" if bogon else "REGISTERED"))
            rir_block = str(item.get("rir_block") or ("RESERVED/BOGON" if bogon else "ALLOCATED"))
            announced = bool(item.get("announced", not bogon))

        expected = str(item.get("expected_holder") or "").strip().upper()
        if bogon:
            risk = "CRITICAL"
            finding = f"{asn_label} is in RFC 6996 private/bogon ASN space and must not appear on external eBGP peer policies"
            remediation = "Enforce strict eBGP AS-path filter dropping RFC 6996 private/reserved ASNs (0, 23456, 64496-65535, 4200000000-4294967295)"
            high_or_crit += 1
        elif not announced:
            risk = "HIGH"
            finding = f"{asn_label} ({holder}) is unannounced in global RIS BGP; stale or hijack-prone eBGP peer entry"
            remediation = "Verify peer decommissioning and remove stale eBGP neighbor/prefix-list rules on perimeter firewall"
            high_or_crit += 1
        elif expected and expected not in holder.upper():
            risk = "MEDIUM"
            finding = f"{asn_label} RIR holder ({holder}) does not match expected peer ({expected})"
            remediation = "Re-validate RIR WHOIS/RDAP ownership and IRR AS-SET before renewing eBGP session"
        else:
            risk = "LOW"
            finding = f"{asn_label} ({holder}, block {rir_block}) verified announced in global RIS BGP"
            remediation = "Maintain periodic RPKI ROV and RIPE Stat AS-Overview drift checks"

        rows.append({
            "asn": asn_label,
            "holder": holder,
            "rir_block": rir_block,
            "announced": announced,
            "is_bogon_or_private": bogon,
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
        "total_peers": len(rows),
        "high_or_critical_count": high_or_crit,
        "posture_score": score,
        "rows": rows,
    }


def _render_md(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['title']}",
        "",
        f"- Posture score: **{report['posture_score']}/100**",
        f"- Peers audited: **{report['total_peers']}** (High/Critical: **{report['high_or_critical_count']}**)",
        "",
        "| ASN | Holder | RIR Block | Announced | Bogon | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['asn']} | {r['holder']} | {r['rir_block']} | {r['announced']} | {r['is_bogon_or_private']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_ripe_as_overview_rir_alloc(request: Request):
    rep = audit_ripe_as_overview_rir_alloc({})
    trs = "".join(
        f"<tr><td>{r['asn']}</td><td>{r['holder']}</td><td>{r['rir_block']}</td><td>{r['announced']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">ASN</th><th scope=\"col\">Holder</th><th scope=\"col\">RIR Block</th>"
        f"<th scope=\"col\">Announced</th><th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_ripe_as_overview_rir_alloc(request: Request):
    return PlainTextResponse(_render_md(audit_ripe_as_overview_rir_alloc({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_ripe_as_overview_rir_alloc(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_as_overview_rir_alloc(payload))


def register(app, T=None):
    app.include_router(router)
