"""Live Zero-Key RIPE Stat BGP AS-Path Length & Prepend / Route-Leak Auditor.

Queries RIPE NCC's public zero-key RIPE Stat AS-Path-Length API over HTTPS
(stat.ripe.net/data/as-path-length/data.json?resource=AS<asn>) to measure global
stripped and unstripped BGP AS-path hop counts across RIS Route Collectors,
flagging suboptimal multi-hop routing, excessive AS-path prepending, or
potential BGP route-leak path inflation. Supports deterministic offline
snapshots for air-gapped audits and CI.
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

MODULE_CODE = "FWV190A"
PAGE_TITLE = "RIPE Stat BGP AS-Path Length & Prepend Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, RFC 7454 BGP Operations Security, IETF draft-ietf-grow-as-path-prepending"

COLS_RIPE_AS_PATH_LENGTH = [
    ("asn", "Evaluated Autonomous System Number", "int"),
    ("collector_count", "RIS Collectors Observing ASN", "int"),
    ("global_avg_stripped_hops", "Mean Stripped BGP AS-Path Hops", "num"),
    ("global_max_stripped_hops", "Max Stripped BGP AS-Path Hops", "int"),
    ("global_max_unstripped_hops", "Max Unstripped BGP AS-Path Hops (Incl. Prepends)", "int"),
    ("live_queried", "Live RIPE Stat AS-Path-Length API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP AS-Path Length & Prepend Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "asn": 64512,
    "max_avg_stripped_hops": 4.5,
    "max_unstripped_hops": 12,
    "live": False,
    "snapshot": {
        "stats": [
            {"number": 0, "count": 500, "location": "Amsterdam", "stripped": {"min": 2, "max": 4, "avg": 2.8}, "unstripped": {"min": 2, "max": 5, "avg": 3.0}},
            {"number": 1, "count": 400, "location": "London", "stripped": {"min": 2, "max": 4, "avg": 2.9}, "unstripped": {"min": 2, "max": 5, "avg": 3.1}},
        ],
    },
}


def _validate_asn(raw: Any) -> int:
    txt = str(raw or "").strip().upper().lstrip("AS")
    val = int(txt)
    if val < 1 or val > 4294967295:
        raise ValueError(f"ASN out of range: {raw!r}")
    return val


def fetch_ripe_as_path_length(asn: int, timeout: int = 20) -> dict[str, Any]:
    """Fetch live AS-path-length statistics from stat.ripe.net (SSRF-locked)."""
    clean_asn = _validate_asn(asn)
    path = f"/data/as-path-length/data.json?{urllib.parse.urlencode({'resource': f'AS{clean_asn}'})}"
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
    max_avg_stripped = float(cfg.get("max_avg_stripped_hops") if cfg.get("max_avg_stripped_hops") is not None else 4.5)
    max_unstripped_lim = int(cfg.get("max_unstripped_hops") if cfg.get("max_unstripped_hops") is not None else 12)
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        asn = _validate_asn(raw_asn)
    except (TypeError, ValueError) as exc:
        return {
            "module": MODULE_CODE,
            "asn": 0,
            "collector_count": 0,
            "global_avg_stripped_hops": 0.0,
            "global_max_stripped_hops": 0,
            "global_max_unstripped_hops": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "ASPL-00",
                "severity": "critical",
                "title": "Invalid Autonomous System Number",
                "detail": str(exc),
                "remediation": "Supply a valid 16-bit or 32-bit ASN (e.g., 6661 or AS6661).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_as_path_length(asn)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "asn": asn,
                "collector_count": 0,
                "global_avg_stripped_hops": 0.0,
                "global_max_stripped_hops": 0,
                "global_max_unstripped_hops": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "ASPL-01",
                    "severity": "high",
                    "title": "Live RIPE Stat AS-Path-Length Query Failed",
                    "detail": f"Unable to query stat.ripe.net for AS{asn}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    stats = snap.get("stats") if isinstance(snap.get("stats"), list) else []
    collector_count = 0
    avg_sum = 0.0
    max_stripped = 0
    max_unstripped = 0

    for item in stats:
        if not isinstance(item, dict):
            continue
        st = item.get("stripped") if isinstance(item.get("stripped"), dict) else {}
        un = item.get("unstripped") if isinstance(item.get("unstripped"), dict) else {}
        if st:
            collector_count += 1
            avg_sum += float(st.get("avg") or 0.0)
            max_stripped = max(max_stripped, int(st.get("max") or 0))
        if un:
            max_unstripped = max(max_unstripped, int(un.get("max") or 0))

    global_avg = round(avg_sum / collector_count, 2) if collector_count > 0 else 0.0

    if collector_count == 0:
        findings.append({
            "check_id": "ASPL-02",
            "severity": "high",
            "title": "No Global RIS Collector AS-Path Data Observed",
            "detail": f"AS{asn} returned 0 RIS collectors in as-path-length.",
            "remediation": "Verify upstream BGP transit sessions and global route propagation.",
        })

    if collector_count > 0 and global_avg > max_avg_stripped:
        findings.append({
            "check_id": "ASPL-03",
            "severity": "high",
            "title": "Mean Stripped BGP AS-Path Length Exceeds Policy Ceiling",
            "detail": f"AS{asn} mean stripped AS-path is {global_avg} hops across {collector_count} collectors (ceiling {max_avg_stripped}).",
            "remediation": "Audit transit/IXP peering topology and inspect for suboptimal valley routing or route leaks.",
        })

    if max_unstripped > max_unstripped_lim:
        findings.append({
            "check_id": "ASPL-04",
            "severity": "medium",
            "title": "Excessive BGP AS-Path Prepending Observed",
            "detail": f"AS{asn} max unstripped AS-path reached {max_unstripped} hops (threshold {max_unstripped_lim}).",
            "remediation": "Limit AS-path prepending to 2-3 hops per IETF GROW BCP to reduce route-hijack exposure.",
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
        "collector_count": collector_count,
        "global_avg_stripped_hops": global_avg,
        "global_max_stripped_hops": max_stripped,
        "global_max_unstripped_hops": max_unstripped,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **ASN**: `AS{res.get('asn')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Collectors**: `{res.get('collector_count')}` | **Avg Stripped Hops**: `{res.get('global_avg_stripped_hops')}` | **Max Stripped/Unstripped**: `{res.get('global_max_stripped_hops')}/{res.get('global_max_unstripped_hops')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (BGP AS-path length & prepend posture passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-as-path-length", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>BGP AS-path length check passed</td><td>Keep prepends minimal per IETF GROW BCP</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>ASN: <code>AS{sample['asn']}</code> | Avg Hops: <strong>{sample['global_avg_stripped_hops']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-as-path-length.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-as-path-length/audit")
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
