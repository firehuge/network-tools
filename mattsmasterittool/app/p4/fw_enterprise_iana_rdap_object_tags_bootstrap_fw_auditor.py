"""Live Zero-Key IANA RDAP Object-Tag Bootstrap Authority & HTTPS FW Auditor (FWV213A)."""
from __future__ import annotations

import http.client
import json
import re
import sqlite3
import time
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_IANA_HOST = "data.iana.org"
_MAX_IANA_BYTES = 262144
_DEFAULT_TAG = "ARIN"
_TAG_RE = re.compile(r"^[A-Z0-9-]{2,32}$")

TABLE = "fw_enterprise_iana_rdap_object_tags_bootstrap_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("object_tag", "Audited RDAP registry object tag", "text"),
    ("registry_rdap_url", "Authoritative registry RDAP HTTPS base URL", "text"),
    ("service_count", "Total service groups in IANA object-tags bootstrap", "int"),
    ("https_only", "Whether all matched RDAP endpoints enforce HTTPS", "bool"),
    ("publication", "IANA object-tags bootstrap publication timestamp", "text"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("posture_grade", "Compliance posture verdict", "text"),
    ("findings_json", "JSON array of findings", "text"),
    ("created_at", "UTC timestamp of audit", "datetime"),
]


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            object_tag TEXT NOT NULL DEFAULT 'ARIN',
            registry_rdap_url TEXT NOT NULL DEFAULT '',
            service_count INTEGER NOT NULL DEFAULT 0,
            https_only INTEGER NOT NULL DEFAULT 1,
            publication TEXT NOT NULL DEFAULT '',
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_tag(raw: Any) -> str:
    text = str(raw or _DEFAULT_TAG).strip().upper()
    if not _TAG_RE.match(text):
        raise ValueError("Invalid RDAP object tag")
    return text


def fetch_iana_rdap_object_tags(object_tag: str = _DEFAULT_TAG, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live IANA RDAP object-tags bootstrap JSON (zero-key, SSRF-locked, bounded)."""
    tag_val = _sanitize_tag(object_tag)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_IANA_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            "/rdap/object-tags.json",
            headers={
                "User-Agent": "MMIT-IANA-RDAP-ObjTags/1.0",
                "Accept": "application/json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_IANA_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "object_tag": tag_val,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    services = data.get("services") or []
    matched_urls: List[str] = []
    for entry in services:
        if not isinstance(entry, list) or len(entry) < 3:
            continue
        tags, urls = entry[1], entry[2]
        if isinstance(tags, list) and tag_val in [str(x).upper() for x in tags]:
            matched_urls = [str(u) for u in urls if isinstance(u, str)]
            break
    https_urls = [u for u in matched_urls if u.startswith("https://")]
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "object_tag": tag_val,
        "service_count": len(services),
        "publication": str(data.get("publication") or ""),
        "registry_rdap_url": https_urls[0] if https_urls else (matched_urls[0] if matched_urls else ""),
        "https_only": bool(https_urls) and all(u.startswith("https://") for u in matched_urls),
    }


def evaluate_iana_rdap_object_tags_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score RDAP object-tag authority availability and HTTPS-only endpoint hygiene."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "iana_rdap_object_tags_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "IANA RDAP object-tags bootstrap fetch failed"),
            }
        )
        risk += 50
    else:
        if int(record.get("service_count") or 0) < 5:
            findings.append(
                {
                    "code": "incomplete_iana_object_tags_table",
                    "severity": "high",
                    "detail": "IANA RDAP object-tags bootstrap returned fewer than 5 registry service groups",
                }
            )
            risk += 35
        if not str(record.get("registry_rdap_url") or "").strip():
            findings.append(
                {
                    "code": "object_tag_missing_authoritative_rdap",
                    "severity": "medium",
                    "detail": "Audited RDAP object tag has no authoritative registry endpoint in IANA bootstrap",
                }
            )
            risk += 25
        elif not record.get("https_only", False):
            findings.append(
                {
                    "code": "object_tag_rdap_non_https_endpoint_present",
                    "severity": "low",
                    "detail": "Matched object-tag RDAP bootstrap entry advertises a non-HTTPS URL",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.iana_rdap_object_tags_bootstrap.v1",
        "object_tag": str(record.get("object_tag", _DEFAULT_TAG)),
        "registry_rdap_url": str(record.get("registry_rdap_url", "")),
        "service_count": int(record.get("service_count", 0)),
        "https_only": bool(record.get("https_only", False)),
        "publication": str(record.get("publication", "")),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-iana-rdap-object-tags-bootstrap/audit")
async def api_iana_rdap_objtags_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    org_id = int(orgs[0]) if orgs else 1
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    tag_val = _sanitize_tag(payload.get("object_tag", _DEFAULT_TAG))
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_iana_rdap_object_tags(tag_val)
    else:
        rec = {
            "ok": True,
            "object_tag": tag_val,
            "service_count": int(payload.get("service_count", 9)),
            "publication": str(payload.get("publication") or "2026-11-24T01:00:03Z"),
            "registry_rdap_url": str(payload.get("registry_rdap_url") or "https://rdap.arin.net/registry/"),
            "https_only": bool(payload.get("https_only", True)),
        }
    result = evaluate_iana_rdap_object_tags_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-iana-rdap-object-tags-bootstrap/report.md")
async def md_iana_rdap_objtags_report() -> PlainTextResponse:
    lines = [
        "# IANA RDAP Object-Tag Bootstrap Authority Audit",
        "",
        "- Endpoint: `https://data.iana.org/rdap/object-tags.json` (zero-key, SSRF-locked)",
        "- Checks: authoritative registry object-tag delegation, HTTPS-only enforcement",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
