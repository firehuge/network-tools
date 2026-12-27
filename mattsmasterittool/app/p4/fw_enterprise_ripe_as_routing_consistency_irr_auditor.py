"""Live Zero-Key RIPE Stat AS-Routing-Consistency (BGP vs IRR/WHOIS) Auditor.

Queries RIPE NCC's public zero-key RIPE Stat AS-Routing-Consistency API over
HTTPS (stat.ripe.net/data/as-routing-consistency/data.json?resource=AS<asn>) to
audit an Autonomous System's announced BGP prefixes against IRR/WHOIS route
objects, flagging unregistered BGP announcements (missing IRR) and stale
WHOIS-only route objects. Supports deterministic offline snapshots for
air-gapped audits and CI.
"""
from __future__ import annotations

import html
import http.client
import json
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV188A"
PAGE_TITLE = "RIPE Stat AS-Routing-Consistency (BGP vs IRR/WHOIS) Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-8, RFC 7454 BGP Operations Security, MANRS IRR Route-Object Hygiene"

COLS_RIPE_AS_ROUTING_CONSISTENCY = [
    ("asn", "Evaluated Autonomous System Number", "int"),
    ("total_prefixes", "Total Prefixes Evaluated (BGP + WHOIS)", "int"),
    ("consistent_prefixes", "Prefixes Present in Both BGP and IRR/WHOIS", "int"),
    ("bgp_only_unregistered", "BGP-Announced Prefixes Missing IRR/WHOIS", "int"),
    ("whois_only_stale", "Stale IRR/WHOIS Prefixes Not in BGP", "int"),
    ("consistency_pct", "BGP-to-IRR Consistency Ratio (%)", "num"),
    ("live_queried", "Live RIPE Stat AS-Routing-Consistency API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "AS BGP-vs-IRR Consistency Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "asn": 64512,
    "min_consistency_pct": 85.0,
    "live": False,
    "snapshot": {
        "prefixes": [
            {"prefix": "192.0.2.0/24", "in_bgp": True, "in_whois": True, "irr_sources": ["ARIN"]},
            {"prefix": "198.51.100.0/24", "in_bgp": True, "in_whois": True, "irr_sources": ["ARIN"]},
        ],
    },
}


def _validate_asn(raw: Any) -> int:
    txt = str(raw or "").strip().upper().lstrip("AS")
    val = int(txt)
    if val < 1 or val > 4294967295:
        raise ValueError(f"ASN out of range: {raw!r}")
    return val


def fetch_ripe_as_routing_consistency(asn: int, timeout: int = 20) -> dict[str, Any]:
    """Fetch live AS-routing-consistency data from stat.ripe.net (SSRF-locked)."""
    clean_asn = _validate_asn(asn)
    path = f"/data/as-routing-consistency/data.json?{urllib.parse.urlencode({'resource': f'AS{clean_asn}'})}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Accept": "application/json",
                "User-Agent": "MMIT-FW-Audit/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(2097152)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(parsed, dict) or parsed.get("status") != "ok":
            raise RuntimeError("RIPE Stat returned non-ok status")
        data = parsed.get("data")
        return data if isinstance(data, dict) else {}
    finally:
        conn.close()


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    raw_asn = cfg.get("asn", 64512)
    min_cons = float(cfg.get("min_consistency_pct") if cfg.get("min_consistency_pct") is not None else 85.0)
    max_bgp_only = int(cfg.get("max_bgp_only_unregistered") if cfg.get("max_bgp_only_unregistered") is not None else 0)
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        asn = _validate_asn(raw_asn)
    except (TypeError, ValueError) as exc:
        return {
            "module": MODULE_CODE,
            "asn": 0,
            "total_prefixes": 0,
            "consistent_prefixes": 0,
            "bgp_only_unregistered": 0,
            "whois_only_stale": 0,
            "consistency_pct": 0.0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "ASRC-00",
                "severity": "critical",
                "title": "Invalid Autonomous System Number",
                "detail": str(exc),
                "remediation": "Supply a valid 16-bit or 32-bit ASN (e.g., 6661 or AS6661).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_as_routing_consistency(asn)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "asn": asn,
                "total_prefixes": 0,
                "consistent_prefixes": 0,
                "bgp_only_unregistered": 0,
                "whois_only_stale": 0,
                "consistency_pct": 0.0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "ASRC-01",
                    "severity": "high",
                    "title": "Live RIPE Stat AS-Routing-Consistency Query Failed",
                    "detail": f"Unable to query stat.ripe.net for AS{asn}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    prefixes = snap.get("prefixes") if isinstance(snap.get("prefixes"), list) else []
    consistent = 0
    bgp_only = 0
    whois_only = 0
    bgp_only_samples: list[str] = []

    for item in prefixes:
        if not isinstance(item, dict):
            continue
        in_bgp = bool(item.get("in_bgp"))
        in_whois = bool(item.get("in_whois"))
        pfx = str(item.get("prefix") or "").strip()
        if in_bgp and in_whois:
            consistent += 1
        elif in_bgp and not in_whois:
            bgp_only += 1
            if pfx and len(bgp_only_samples) < 8:
                bgp_only_samples.append(pfx)
        elif in_whois and not in_bgp:
            whois_only += 1

    total = consistent + bgp_only + whois_only
    bgp_total = consistent + bgp_only
    cons_pct = round((100.0 * consistent / bgp_total), 2) if bgp_total > 0 else 0.0

    if total == 0:
        findings.append({
            "check_id": "ASRC-02",
            "severity": "high",
            "title": "No BGP or IRR/WHOIS Prefixes Found for AS",
            "detail": f"AS{asn} returned 0 prefixes across BGP and IRR/WHOIS.",
            "remediation": "Verify ASN registration, upstream BGP sessions, and IRR route objects.",
        })

    if bgp_only > max_bgp_only:
        findings.append({
            "check_id": "ASRC-03",
            "severity": "high",
            "title": "BGP-Announced Prefixes Missing IRR/WHOIS Route Objects",
            "detail": f"AS{asn} announces {bgp_only} prefix(es) missing IRR/WHOIS registration (e.g., {', '.join(bgp_only_samples) or 'n/a'}).",
            "remediation": "Register matching IRR route/route6 objects and RPKI ROAs so transit filters do not drop traffic.",
        })

    if bgp_total > 0 and cons_pct < min_cons:
        findings.append({
            "check_id": "ASRC-04",
            "severity": "high",
            "title": "AS BGP-to-IRR Consistency Below Policy Threshold",
            "detail": f"AS{asn} BGP-to-IRR consistency is {cons_pct}% ({consistent}/{bgp_total}), below {min_cons}%.",
            "remediation": "Reconcile active BGP announcements with authoritative RIR/IRR databases.",
        })

    if whois_only > 0:
        findings.append({
            "check_id": "ASRC-05",
            "severity": "medium",
            "title": "Stale IRR/WHOIS Route Objects Not Announced in BGP",
            "detail": f"AS{asn} has {whois_only} IRR/WHOIS route object(s) not currently seen in global BGP.",
            "remediation": "Prune obsolete IRR route objects to prevent unauthorized prefix hijacking via stale filters.",
        })

    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "asn": asn,
        "total_prefixes": total,
        "consistent_prefixes": consistent,
        "bgp_only_unregistered": bgp_only,
        "whois_only_stale": whois_only,
        "consistency_pct": cons_pct,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **ASN**: `AS{res.get('asn')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Consistency**: `{res.get('consistency_pct')}%` (`{res.get('consistent_prefixes')}` matched, `{res.get('bgp_only_unregistered')}` BGP-only, `{res.get('whois_only_stale')}` WHOIS-only)",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (AS BGP-to-IRR routing consistency passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-as-routing-consistency", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>AS BGP-to-IRR consistency passed</td><td>Maintain MANRS IRR/RPKI hygiene</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>ASN: <code>AS{sample['asn']}</code> | Consistency: <strong>{sample['consistency_pct']}%</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-as-routing-consistency.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-as-routing-consistency/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
