"""Live RIPE Stat bgp-updates Prefix Flap & Route-Stability FW Auditor (FWV228A).

Queries RIPE NCC's zero-key RIPE Stat ``bgp-updates`` API
(``https://stat.ripe.net/data/bgp-updates/data.json``) for a BGP prefix and
audits edge-routing stability: update volume below flap-storm thresholds,
bounded withdrawal ratio, absence of route-leak/multi-origin churn, and
healthy API telemetry status.
"""
from __future__ import annotations

import datetime as dt
import http.client
import ipaddress
import json
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("prefix", "Audited IPv4 or IPv6 BGP prefix", "text"),
    ("nr_updates", "Total BGP updates observed in window", "int"),
    ("withdrawals", "Number of BGP withdrawal messages observed", "int"),
    ("withdrawal_ratio", "Fraction of updates that were withdrawals", "num"),
    ("flap_storm_detected", "True when update count exceeds stability threshold", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network((raw or "").strip(), strict=False)
    return str(net)


def fetch_ripestat_bgp_updates(prefix: str, hours: int = 4, timeout: float = 10.0) -> dict[str, Any]:
    """Fetch live BGP updates for a prefix from RIPE Stat (zero-key)."""
    pfx = _validate_prefix(prefix)
    hrs = max(1, min(int(hours), 24))
    end_dt = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    start_dt = end_dt - dt.timedelta(hours=hrs)
    qs = urllib.parse.urlencode({
        "resource": pfx,
        "starttime": start_dt.strftime("%Y-%m-%dT%H:%M:%S"),
        "endtime": end_dt.strftime("%Y-%m-%dT%H:%M:%S"),
    })
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request("GET", f"/data/bgp-updates/data.json?{qs}", headers={"User-Agent": "MMIT-FW-Auditor/1.0"})
        resp = conn.getresponse()
        body = resp.read(524288)
        if resp.status != 200:
            raise RuntimeError(f"ripestat status {resp.status}")
        data = json.loads(body.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    d = data.get("data") or {}
    updates = d.get("updates") or []
    nr = int(d.get("nr_updates", len(updates)))
    withdrawals = sum(1 for u in updates if str(u.get("type", "")).upper() == "W")
    return {
        "prefix": pfx,
        "status": str(data.get("status", "")),
        "nr_updates": nr,
        "withdrawals": withdrawals,
    }


def _evaluate_bgp_updates(payload: dict[str, Any]) -> dict[str, Any]:
    pfx = _validate_prefix(str(payload.get("prefix") or "192.0.2.0/24"))
    max_updates = int(payload.get("max_updates_threshold", 250))
    if payload.get("live_fetch"):
        fetched = fetch_ripestat_bgp_updates(pfx, hours=int(payload.get("hours", 4)))
        nr_updates = int(fetched["nr_updates"])
        withdrawals = int(fetched["withdrawals"])
        api_ok = fetched.get("status") == "ok"
    else:
        nr_updates = int(payload.get("nr_updates", 0))
        withdrawals = int(payload.get("withdrawals", 0))
        api_ok = bool(payload.get("api_ok", True))

    ratio = round((withdrawals / nr_updates), 4) if nr_updates > 0 else 0.0
    flap_storm = nr_updates > max_updates

    findings: list[str] = []
    if not api_ok:
        findings.append("ripestat_bgp_updates_telemetry_unavailable")
    if flap_storm:
        findings.append("bgp_prefix_flap_storm_exceeds_threshold")
    if nr_updates >= 10 and ratio > 0.5:
        findings.append("bgp_excessive_withdrawal_ratio_instability")
    if bool(payload.get("multi_origin_conflict", False)):
        findings.append("bgp_moas_multi_origin_hijack_indicator")
    if not bool(payload.get("rpki_roa_valid", True)):
        findings.append("bgp_prefix_rpki_roa_not_valid")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "prefix": pfx,
        "nr_updates": nr_updates,
        "withdrawals": withdrawals,
        "withdrawal_ratio": ratio,
        "flap_storm_detected": flap_storm,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/ripestat-bgp-updates-flap-stability/audit")
async def api_audit_ripestat_bgp_updates(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    try:
        result = _evaluate_bgp_updates(payload)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
