"""Firewall v2890 (FWV174A): Live Zero-Key RIPE Stat Prefix-Overview & Origin-ASN MOAS Consistency Auditor."""
from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.parse
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "ripe-prefix-overview-moas-fw-sec"
MODULE_TITLE = "Live RIPE Stat Prefix-Overview & Origin-ASN MOAS Firewall Auditor"
API_PATH = "/api/v1/network/ripe-prefix-overview-moas-fw-sec/audit"
UI_PATH = "/network/ripe-prefix-overview-moas-fw-sec"
MD_PATH = "/network/ripe-prefix-overview-moas-fw-sec.md"

COLS_RIPE_PREFIX_OVERVIEW_MOAS_FW_SEC = [
    ("prefix", "Public perimeter CIDR prefix audited", "text"),
    ("expected_origin_asn", "Expected originating ASN from perimeter BGP policy", "int"),
    ("observed_origin_asns", "Comma-separated origin ASNs observed in global RIS BGP", "text"),
    ("moas_detected", "Whether Multi-Origin AS (MOAS) conflict is detected", "bool"),
    ("announced", "Whether prefix is actively announced in global RIS BGP", "bool"),
    ("rir_block", "Allocated RIR IP block returned by RIPE Stat", "text"),
    ("live_http_status", "HTTP status from live stat.ripe.net prefix-overview API (0 if offline)", "int"),
    ("risk_level", "Computed BGP prefix hijack/drift risk (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary origin-ASN or MOAS consistency finding", "text"),
    ("remediation", "Recommended RPKI ROA or perimeter eBGP remediation", "text"),
]


def _is_non_global(prefix: str) -> bool:
    try:
        return not ipaddress.ip_network(str(prefix or "").strip(), strict=False).is_global
    except ValueError:
        return True


def fetch_ripe_prefix_overview(prefix: str, timeout: float = 10.0) -> dict[str, Any]:
    pfx = str(prefix or "").strip()
    if not pfx:
        return {"ok": False, "http_status": 0, "error": "Empty prefix"}
    q = urllib.parse.quote(pfx, safe="/:")
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/prefix-overview/data.json?resource={q}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "http_status": resp.status, "error": f"HTTP {resp.status}"}
        payload = json.loads(raw)
        data = payload.get("data") or {}
        asns = [int(a.get("asn")) for a in (data.get("asns") or []) if isinstance(a, dict) and a.get("asn") is not None]
        block = data.get("block") or {}
        return {
            "ok": True,
            "http_status": resp.status,
            "announced": bool(data.get("announced", False)),
            "asns": asns,
            "rir_block": str(block.get("resource") or "UNALLOCATED"),
        }
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": str(exc)}
    finally:
        conn.close()


def audit_ripe_prefix_overview_moas(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    live_probe = bool(data.get("live_probe", False))
    prefixes = data.get("prefixes")
    if not isinstance(prefixes, list) or not prefixes:
        prefixes = [
            {"prefix": "198.51.100.0/24", "expected_origin_asn": 64512, "observed_asns": [64512], "announced": True, "rir_block": "198.51.100.0/24"},
            {"prefix": "203.0.113.0/24", "expected_origin_asn": 64512, "observed_asns": [64512, 64599], "announced": True, "rir_block": "203.0.113.0/24"},
            {"prefix": "192.0.2.0/24", "expected_origin_asn": 64512, "observed_asns": [], "announced": False, "rir_block": "192.0.2.0/24"},
        ]

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in prefixes[:50]:
        if not isinstance(item, dict):
            continue
        pfx = str(item.get("prefix") or "198.51.100.0/24").strip()
        exp_asn = int(item.get("expected_origin_asn") or 0)
        http_status = 0
        if live_probe and not _is_non_global(pfx):
            live = fetch_ripe_prefix_overview(pfx)
            http_status = int(live.get("http_status") or 0)
            asns = live.get("asns") if live.get("ok") else (item.get("observed_asns") or [])
            announced = bool(live.get("announced", item.get("announced", False)))
            rir_block = str(live.get("rir_block") or item.get("rir_block") or "UNKNOWN")
        else:
            asns = [int(x) for x in (item.get("observed_asns") or [])]
            announced = bool(item.get("announced", bool(asns)))
            rir_block = str(item.get("rir_block") or "ALLOCATED")

        moas = len(set(asns)) > 1
        obs_str = ",".join(f"AS{a}" for a in asns) if asns else "NONE"
        if moas:
            risk = "CRITICAL"
            finding = f"{pfx} exhibits Multi-Origin AS (MOAS) conflict ({obs_str}); possible BGP prefix hijack or unauthorized announcement"
            remediation = "Publish strict RPKI ROA with exact maxLength and alert upstream transit providers to filter rogue origin ASN"
            high_or_crit += 1
        elif announced and exp_asn and exp_asn not in asns:
            risk = "CRITICAL"
            finding = f"{pfx} is originated by {obs_str} instead of expected AS{exp_asn}"
            remediation = "Verify RPKI ROA and IRR route object immediately; investigate unauthorized origin ASN"
            high_or_crit += 1
        elif not announced:
            risk = "HIGH"
            finding = f"{pfx} is unannounced in global RIS BGP; verify perimeter NAT/BGP advertisement or reclaim stale firewall rules"
            remediation = "Audit perimeter eBGP network statements and remove unused public NAT/VIP firewall rules"
            high_or_crit += 1
        else:
            risk = "LOW"
            finding = f"{pfx} cleanly originated by {obs_str} within RIR block {rir_block}"
            remediation = "Maintain continuous RPKI ROV and RIPE Stat prefix-overview MOAS monitoring"

        rows.append({
            "prefix": pfx,
            "expected_origin_asn": exp_asn,
            "observed_origin_asns": obs_str,
            "moas_detected": moas,
            "announced": announced,
            "rir_block": rir_block,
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
        "total_prefixes": len(rows),
        "high_or_critical_count": high_or_crit,
        "posture_score": score,
        "rows": rows,
    }


def _render_md(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['title']}",
        "",
        f"- Posture score: **{report['posture_score']}/100**",
        f"- Prefixes audited: **{report['total_prefixes']}** (High/Critical: **{report['high_or_critical_count']}**)",
        "",
        "| Prefix | Expected ASN | Observed Origins | MOAS | Announced | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['prefix']} | AS{r['expected_origin_asn']} | {r['observed_origin_asns']} | {r['moas_detected']} | {r['announced']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_ripe_prefix_overview_moas(request: Request):
    rep = audit_ripe_prefix_overview_moas({})
    trs = "".join(
        f"<tr><td>{r['prefix']}</td><td>{r['observed_origin_asns']}</td><td>{r['moas_detected']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">Prefix</th><th scope=\"col\">Observed Origins</th><th scope=\"col\">MOAS</th>"
        f"<th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_ripe_prefix_overview_moas(request: Request):
    return PlainTextResponse(_render_md(audit_ripe_prefix_overview_moas({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_ripe_prefix_overview_moas(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_prefix_overview_moas(payload))


def register(app, T=None):
    app.include_router(router)
