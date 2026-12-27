"""Live Zero-Key RIPE Stat RIS-Prefixes Origination & Transit-Leak Auditor.

Queries RIPE NCC's public zero-key RIPE Stat RIS-Prefixes API over HTTPS
(stat.ripe.net/data/ris-prefixes/data.json?resource=AS<asn>&list_prefixes=true)
to audit an Autonomous System's IPv4/IPv6 originated vs transited BGP prefix
footprint, flagging stub/enterprise ASNs unexpectedly transiting third-party
prefixes (BGP route-leak signature) or lacking dual-stack IPv6 origination.
Supports deterministic offline snapshots for air-gapped audits and CI.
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

MODULE_CODE = "FWV191A"
PAGE_TITLE = "RIPE Stat RIS-Prefixes Origination & Transit-Leak Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, RFC 7908 BGP Route Leak Problem Definition, RFC 9234 OTC"

COLS_RIPE_RIS_PREFIXES = [
    ("asn", "Evaluated Autonomous System Number", "int"),
    ("v4_originating", "IPv4 Originated Prefixes", "int"),
    ("v6_originating", "IPv6 Originated Prefixes", "int"),
    ("v4_transiting", "IPv4 Transited Prefixes", "int"),
    ("v6_transiting", "IPv6 Transited Prefixes", "int"),
    ("live_queried", "Live RIPE Stat RIS-Prefixes API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP Origination & Transit-Leak Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "asn": 64512,
    "stub_as_expected": True,
    "max_transiting_prefixes": 0,
    "require_ipv6": True,
    "live": False,
    "snapshot": {
        "counts": {
            "v4": {"originating": 4, "transiting": 0},
            "v6": {"originating": 1, "transiting": 0},
        },
    },
}


def _validate_asn(raw: Any) -> int:
    txt = str(raw or "").strip().upper().lstrip("AS")
    val = int(txt)
    if val < 1 or val > 4294967295:
        raise ValueError(f"ASN out of range: {raw!r}")
    return val


def fetch_ripe_ris_prefixes(asn: int, timeout: int = 20) -> dict[str, Any]:
    """Fetch live RIS-prefixes counts from stat.ripe.net (SSRF-locked)."""
    clean_asn = _validate_asn(asn)
    qs = urllib.parse.urlencode({"resource": f"AS{clean_asn}", "list_prefixes": "false"})
    path = f"/data/ris-prefixes/data.json?{qs}"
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
        raw = resp.read(524288)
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
    stub_as = bool(cfg.get("stub_as_expected", False))
    max_transiting = cfg.get("max_transiting_prefixes")
    require_ipv6 = bool(cfg.get("require_ipv6", False))
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        asn = _validate_asn(raw_asn)
    except (TypeError, ValueError) as exc:
        return {
            "module": MODULE_CODE,
            "asn": 0,
            "v4_originating": 0,
            "v6_originating": 0,
            "v4_transiting": 0,
            "v6_transiting": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "RISP-00",
                "severity": "critical",
                "title": "Invalid Autonomous System Number",
                "detail": str(exc),
                "remediation": "Supply a valid 16-bit or 32-bit ASN (e.g., 6661 or AS6661).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_ris_prefixes(asn)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "asn": asn,
                "v4_originating": 0,
                "v6_originating": 0,
                "v4_transiting": 0,
                "v6_transiting": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "RISP-01",
                    "severity": "high",
                    "title": "Live RIPE Stat RIS-Prefixes Query Failed",
                    "detail": f"Unable to query stat.ripe.net for AS{asn}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    counts = snap.get("counts") if isinstance(snap.get("counts"), dict) else {}
    v4 = counts.get("v4") if isinstance(counts.get("v4"), dict) else {}
    v6 = counts.get("v6") if isinstance(counts.get("v6"), dict) else {}
    v4_orig = int(v4.get("originating") or 0)
    v6_orig = int(v6.get("originating") or 0)
    v4_tran = int(v4.get("transiting") or 0)
    v6_tran = int(v6.get("transiting") or 0)
    total_orig = v4_orig + v6_orig
    total_tran = v4_tran + v6_tran

    if total_orig == 0:
        findings.append({
            "check_id": "RISP-02",
            "severity": "high",
            "title": "Zero Originated BGP Prefixes Observed in Global RIS",
            "detail": f"AS{asn} currently originates 0 IPv4/IPv6 prefixes in global RIS.",
            "remediation": "Verify eBGP edge sessions and outbound prefix-list announcements.",
        })

    if stub_as and total_tran > 0:
        findings.append({
            "check_id": "RISP-03",
            "severity": "critical",
            "title": "Stub / Enterprise AS Unexpectedly Transiting Third-Party Prefixes (Route Leak)",
            "detail": f"AS{asn} is marked stub_as_expected=True but transits {total_tran} prefix(es) ({v4_tran} v4, {v6_tran} v6).",
            "remediation": "Enforce strict outbound AS-path filter (^$) and RFC 9234 Only-To-Customer (OTC) on all eBGP peers.",
        })
    elif max_transiting is not None and total_tran > int(max_transiting):
        findings.append({
            "check_id": "RISP-04",
            "severity": "high",
            "title": "Transited Prefix Count Exceeds Policy Ceiling",
            "detail": f"AS{asn} transits {total_tran} prefix(es), exceeding ceiling {int(max_transiting)}.",
            "remediation": "Audit downstream customer cones and apply max-prefix + IRR prefix-list filters.",
        })

    if require_ipv6 and v6_orig == 0:
        findings.append({
            "check_id": "RISP-05",
            "severity": "medium",
            "title": "No IPv6 Prefixes Originated (Dual-Stack Policy Gap)",
            "detail": f"AS{asn} originates {v4_orig} IPv4 prefix(es) but 0 IPv6 prefixes.",
            "remediation": "Advertise RIR-assigned IPv6 space with RPKI ROAs per OMB M-21-07 / enterprise dual-stack mandate.",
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
        "v4_originating": v4_orig,
        "v6_originating": v6_orig,
        "v4_transiting": v4_tran,
        "v6_transiting": v6_tran,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **ASN**: `AS{res.get('asn')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Originating**: `{res.get('v4_originating')}` IPv4 / `{res.get('v6_originating')}` IPv6 | **Transiting**: `{res.get('v4_transiting')}` IPv4 / `{res.get('v6_transiting')}` IPv6",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (RIS-prefixes origination & transit-leak posture passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-ris-prefixes", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>RIS-prefixes origination check passed</td><td>Maintain RFC 9234 OTC &amp; AS-path filters</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>ASN: <code>AS{sample['asn']}</code> | Originating: <strong>{sample['v4_originating']} v4 / {sample['v6_originating']} v6</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-ris-prefixes.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-ris-prefixes/audit")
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
