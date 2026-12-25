"""CISA KEV Risk-Based Vulnerability Prioritization.

Offline-first CISA Known Exploited Vulnerabilities (KEV) catalog importer (manual JSON upload for
air-gapped deployments plus an optional, SSRF-safe live feed that is strictly disabled by default).
Correlates org-scoped vulnerability scan findings (vs_findings), host CVE records (asset_cves),
and SBOM component inventory (sbom_comps/sbom_docs) against KEV due dates, ransomware campaign
status, and asset criticality to compute deterministic priority buckets (P0-Overdue, P1-Immediate,
P2-Urgent, P3-Scheduled), with 1-click promotion into poam_items via the ConMon SLA engine.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import socket
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response

from .. import db as _db
from .. import security as sec
from ..main import audit, render, require, user
from ..main_p2 import go
from . import apiq, conmon, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Server", "ISSO", "Auditor", "Network")
MANAGE_ROLES = ("Server", "ISSO")

MAX_KEV_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap for air-gapped JSON uploads & feed responses
DEFAULT_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ALLOWED_KEV_HOSTS = frozenset({"www.cisa.gov", "raw.githubusercontent.com"})
DEFAULT_EPSS_API_URL = "https://api.first.org/data/v1/epss"

CVE_EXACT_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CVE_FIND_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

VALID_PRIORITIES = ("P0-Overdue", "P1-Immediate", "P2-Urgent", "P3-Scheduled")
VALID_DUE_STATES = ("overdue", "due_soon", "upcoming", "unknown")
VALID_RANSOMWARE = ("known", "unknown")
_PRIORITY_RANK = {p: idx for idx, p in enumerate(VALID_PRIORITIES)}
_OPEN_STATUSES = frozenset({"open", "new", "active", "in_progress", "in progress", "reopened", ""})

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS kev_catalog_entries(
  cve_id TEXT PRIMARY KEY,
  vendor_project TEXT DEFAULT '',
  product TEXT DEFAULT '',
  vulnerability_name TEXT DEFAULT '',
  date_added TEXT DEFAULT '',
  short_description TEXT DEFAULT '',
  required_action TEXT DEFAULT '',
  due_date TEXT DEFAULT '',
  known_ransomware_use TEXT DEFAULT 'Unknown',
  notes TEXT DEFAULT '',
  catalog_version TEXT DEFAULT '',
  imported_at TEXT DEFAULT '',
  source TEXT DEFAULT 'manual_upload'
);
CREATE INDEX IF NOT EXISTS ix_kev_catalog_due ON kev_catalog_entries(due_date);

CREATE TABLE IF NOT EXISTS kev_import_runs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL DEFAULT 1,
  source TEXT NOT NULL DEFAULT 'manual_upload',
  catalog_version TEXT DEFAULT '',
  entry_count INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  actor TEXT DEFAULT '',
  created_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_kev_import_runs_org ON kev_import_runs(org_id, id DESC);

CREATE TABLE IF NOT EXISTS kev_feed_config(
  org_id INTEGER PRIMARY KEY,
  live_feed_enabled INTEGER NOT NULL DEFAULT 0,
  feed_url TEXT NOT NULL DEFAULT 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  updated_by TEXT DEFAULT '',
  updated_at TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS kev_epss_scores(
  cve_id TEXT PRIMARY KEY,
  epss REAL NOT NULL DEFAULT 0.0,
  percentile REAL NOT NULL DEFAULT 0.0,
  score_date TEXT DEFAULT '',
  fetched_at TEXT DEFAULT ''
);
"""

COLS_KEV_PRIORITY = (
    ("source_key", "Deterministic deduplication key for POA&M linkage", "text"),
    ("org_id", "Organization ID", "int"),
    ("cve_id", "CISA KEV CVE identifier", "text"),
    ("priority", "Risk-based priority bucket (P0-Overdue, P1-Immediate, P2-Urgent, P3-Scheduled)", "text"),
    ("risk_score", "Deterministic composite risk score (0-100)", "int"),
    ("due_date", "CISA BOD 22-01 KEV remediation due date (YYYY-MM-DD)", "text"),
    ("due_state", "Due date urgency state (overdue, due_soon, upcoming, unknown)", "text"),
    ("days_to_due", "Days remaining until KEV due date (negative when overdue)", "int"),
    ("known_ransomware_use", "Known ransomware campaign use status (Known or Unknown)", "text"),
    ("vendor_project", "KEV vendor or project name", "text"),
    ("product", "KEV affected product name", "text"),
    ("vulnerability_name", "KEV vulnerability title", "text"),
    ("required_action", "CISA required remediation action", "text"),
    ("source_type", "Correlated inventory source (vs_findings, asset_cves, sbom_comps)", "text"),
    ("asset_id", "Correlated asset ID when applicable", "int"),
    ("asset_name", "Affected asset or SBOM product name", "text"),
    ("asset_criticality", "Normalized asset criticality (critical, high, medium, low)", "text"),
    ("package_name", "Affected software package or component name", "text"),
    ("installed_version", "Installed package version", "text"),
    ("fixed_version", "Fixed package version when available", "text"),
    ("cvss", "CVSS base score", "num"),
    ("severity", "Normalized finding severity (critical, high, medium, low)", "text"),
    ("epss_score", "FIRST EPSS 30-day exploitation probability (0.0-1.0, optional)", "num"),
    ("epss_percentile", "FIRST EPSS percentile rank across all CVEs (0.0-1.0, optional)", "num"),
    ("poam_promoted", "Whether this KEV finding is already linked to an active POA&M item", "bool"),
    ("poam_id", "Linked POA&M item ID when promoted", "int"),
)
KEEP_KEV_PRIORITY = tuple(c[0] for c in COLS_KEV_PRIORITY)


def migrate() -> None:
    with _db.conn() as c:
        c.executescript(SCHEMA)


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _FORMULA_PREFIXES:
        return "'" + s
    return s


def _safe_query(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...]) -> list[Any]:
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return []


def _row_get(row: Any, key: str, idx: int, default: Any = "") -> Any:
    try:
        val = row[key]
    except (KeyError, IndexError, TypeError):
        try:
            val = row[idx]
        except (IndexError, TypeError):
            val = default
    return default if val is None else val


def _parse_date(raw: Any) -> Optional[date]:
    s = str(raw or "").strip()
    if len(s) < 10:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _norm_criticality(raw: Any, asset_type: Any = "") -> str:
    s = str(raw or "").strip().lower()
    if s in ("critical", "tier1", "tier 1", "t1", "1", "mission-critical", "mission critical", "mission_critical"):
        return "critical"
    if s in ("high", "tier2", "tier 2", "t2", "2"):
        return "high"
    if s in ("medium", "med", "moderate", "tier3", "tier 3", "t3", "3"):
        return "medium"
    if s in ("low", "tier4", "tier 4", "t4", "4"):
        return "low"
    t = str(asset_type or "").strip().lower()
    if any(k in t for k in ("firewall", "core", "domain controller", "hypervisor", "router")):
        return "high"
    return "medium"


def _norm_severity(cvss: Optional[float], raw_sev: Any = "") -> str:
    s = str(raw_sev or "").strip().lower()
    if s in ("critical", "crit"):
        return "critical"
    if s in ("high",):
        return "high"
    if s in ("medium", "med", "moderate"):
        return "medium"
    if s in ("low", "info", "informational"):
        return "low"
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0:
            return "low"
    return "high"


def _norm_ransomware(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    return "Known" if s == "known" else "Unknown"


def _record_kev_audit(conn: sqlite3.Connection, org_id: int, actor: str, action: str, ts_iso: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, who, action, org_id) VALUES(?,?,?,?)",
            (ts_iso, str(actor or "system"), action, int(org_id)),
        )
    except sqlite3.OperationalError:
        try:
            conn.execute(
                "INSERT INTO audit(ts, who, action) VALUES(?,?,?)",
                (ts_iso, str(actor or "system"), action),
            )
        except sqlite3.OperationalError:
            pass


# ------------------------------------------------------------------ SSRF-safe feed URL validation

def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_kev_feed_url(url: str) -> str:
    """Strictly allowlist official CISA KEV HTTPS feed URLs and reject private/IP/non-HTTPS targets."""
    cleaned = str(url or "").strip()
    if not cleaned:
        raise ValueError("Feed URL is required")
    if len(cleaned) > 512:
        raise ValueError("Feed URL exceeds maximum allowed length")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("Live KEV feed URL must use https://")
    if parsed.username or parsed.password:
        raise ValueError("Live KEV feed URL must not include embedded credentials")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Live KEV feed URL is missing a hostname")
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if _is_forbidden_ip(ip_obj) or True:
            raise ValueError("Direct IP addresses are not permitted for the live KEV feed")
    except ValueError as exc:
        if "Direct IP addresses" in str(exc):
            raise
    if host not in ALLOWED_KEV_HOSTS:
        raise ValueError(
            "Live KEV feed host must be www.cisa.gov or raw.githubusercontent.com/cisagov/..."
        )
    if host == "raw.githubusercontent.com" and not (parsed.path or "").startswith("/cisagov/"):
        raise ValueError("GitHub KEV feed path must start with /cisagov/")
    if parsed.port not in (None, 443):
        raise ValueError("Live KEV feed URL must use standard HTTPS port 443")
    return cleaned


def _verify_public_dns(hostname: str) -> None:
    """Resolve hostname and reject any private, loopback, link-local, or metadata IP."""
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve KEV feed host: {exc}") from exc
    if not infos:
        raise ValueError("KEV feed host resolved to no addresses")
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_forbidden_ip(ip_obj):
            raise ValueError("KEV feed host resolved to a non-public IP address")


# ------------------------------------------------------------------ Feed config & catalog import

def get_kev_feed_config(conn: sqlite3.Connection, org_id: int) -> dict[str, Any]:
    _ensure_schema(conn)
    oid = int(org_id)
    rows = _safe_query(
        conn,
        "SELECT org_id, live_feed_enabled, feed_url, updated_by, updated_at "
        "FROM kev_feed_config WHERE org_id=?",
        (oid,),
    )
    if not rows:
        return {
            "org_id": oid,
            "live_feed_enabled": False,
            "feed_url": DEFAULT_KEV_FEED_URL,
            "updated_by": "",
            "updated_at": "",
        }
    r = rows[0]
    return {
        "org_id": oid,
        "live_feed_enabled": bool(int(_row_get(r, "live_feed_enabled", 1, 0))),
        "feed_url": str(_row_get(r, "feed_url", 2, DEFAULT_KEV_FEED_URL) or DEFAULT_KEV_FEED_URL),
        "updated_by": str(_row_get(r, "updated_by", 3, "")),
        "updated_at": str(_row_get(r, "updated_at", 4, "")),
    }


def save_kev_feed_config(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    live_feed_enabled: bool,
    feed_url: str,
    actor: str,
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    _ensure_schema(conn)
    oid = int(org_id)
    valid_url = validate_kev_feed_url(feed_url or DEFAULT_KEV_FEED_URL)
    ts_iso = (as_of or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    flag = 1 if live_feed_enabled else 0
    conn.execute(
        "INSERT INTO kev_feed_config(org_id, live_feed_enabled, feed_url, updated_by, updated_at) "
        "VALUES(?,?,?,?,?) "
        "ON CONFLICT(org_id) DO UPDATE SET "
        "live_feed_enabled=excluded.live_feed_enabled, "
        "feed_url=excluded.feed_url, "
        "updated_by=excluded.updated_by, "
        "updated_at=excluded.updated_at",
        (oid, flag, valid_url, str(actor or "system"), ts_iso),
    )
    _record_kev_audit(
        conn,
        oid,
        actor,
        f"Updated CISA KEV live feed config (enabled={bool(flag)})",
        ts_iso,
    )
    return get_kev_feed_config(conn, oid)


def import_kev_catalog_bytes(
    conn: sqlite3.Connection,
    raw: bytes,
    *,
    org_id: int,
    actor: str,
    source: str = "manual_upload",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Validate and idempotently upsert a CISA KEV JSON catalog payload with SHA-256 provenance."""
    _ensure_schema(conn)
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("KEV catalog payload must be bytes")
    if len(raw) > MAX_KEV_UPLOAD_BYTES:
        raise HTTPException(413, f"KEV catalog upload exceeds {MAX_KEV_UPLOAD_BYTES} bytes")
    if not raw.strip():
        raise ValueError("KEV catalog payload is empty")

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid CISA KEV JSON: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("CISA KEV JSON must be an object containing a 'vulnerabilities' list")

    vulns = payload["vulnerabilities"]
    catalog_version = str(
        payload.get("catalogVersion") or payload.get("dateReleased") or "unknown"
    ).strip()[:80]
    sha256_hex = hashlib.sha256(raw).hexdigest()
    ts_iso = (as_of or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    src = "live_feed" if source == "live_feed" else "manual_upload"

    upserted = 0
    skipped_invalid = 0
    for item in vulns:
        if not isinstance(item, dict):
            skipped_invalid += 1
            continue
        cve_id = str(item.get("cveID") or item.get("cve_id") or "").strip().upper()
        if not CVE_EXACT_RE.match(cve_id):
            skipped_invalid += 1
            continue
        vendor_project = str(item.get("vendorProject") or item.get("vendor_project") or "").strip()[:160]
        product = str(item.get("product") or "").strip()[:160]
        vuln_name = str(item.get("vulnerabilityName") or item.get("vulnerability_name") or "").strip()[:240]
        date_added = str(item.get("dateAdded") or item.get("date_added") or "").strip()[:32]
        short_desc = str(item.get("shortDescription") or item.get("short_description") or "").strip()[:1000]
        req_action = str(item.get("requiredAction") or item.get("required_action") or "").strip()[:500]
        due_date = str(item.get("dueDate") or item.get("due_date") or "").strip()[:32]
        ransomware = _norm_ransomware(
            item.get("knownRansomwareCampaignUse") or item.get("known_ransomware_use") or "Unknown"
        )
        notes = str(item.get("notes") or "").strip()[:1000]

        conn.execute(
            "INSERT INTO kev_catalog_entries("
            "cve_id, vendor_project, product, vulnerability_name, date_added, short_description, "
            "required_action, due_date, known_ransomware_use, notes, catalog_version, imported_at, source"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(cve_id) DO UPDATE SET "
            "vendor_project=excluded.vendor_project, "
            "product=excluded.product, "
            "vulnerability_name=excluded.vulnerability_name, "
            "date_added=excluded.date_added, "
            "short_description=excluded.short_description, "
            "required_action=excluded.required_action, "
            "due_date=excluded.due_date, "
            "known_ransomware_use=excluded.known_ransomware_use, "
            "notes=excluded.notes, "
            "catalog_version=excluded.catalog_version, "
            "imported_at=excluded.imported_at, "
            "source=excluded.source",
            (
                cve_id,
                vendor_project,
                product,
                vuln_name,
                date_added,
                short_desc,
                req_action,
                due_date,
                ransomware,
                notes,
                catalog_version,
                ts_iso,
                src,
            ),
        )
        upserted += 1

    if upserted == 0:
        raise ValueError("No valid CISA KEV CVE entries found in catalog payload")

    cur = conn.execute(
        "INSERT INTO kev_import_runs(org_id, source, catalog_version, entry_count, sha256, actor, created_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (int(org_id), src, catalog_version, upserted, sha256_hex, str(actor or "system"), ts_iso),
    )
    _record_kev_audit(
        conn,
        int(org_id),
        actor,
        f"Imported CISA KEV catalog {catalog_version} ({upserted} CVEs, source={src}, sha256={sha256_hex[:12]})",
        ts_iso,
    )
    return {
        "run_id": int(cur.lastrowid),
        "org_id": int(org_id),
        "source": src,
        "catalog_version": catalog_version,
        "entry_count": upserted,
        "skipped_invalid": skipped_invalid,
        "sha256": sha256_hex,
        "imported_at": ts_iso,
    }


def sync_kev_live_feed(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Opt-in SSRF-safe live sync of the official CISA KEV JSON feed (strictly disabled by default)."""
    cfg = get_kev_feed_config(conn, org_id)
    if not cfg["live_feed_enabled"]:
        raise HTTPException(400, "Live CISA KEV feed is disabled for this organization")
    valid_url = validate_kev_feed_url(cfg["feed_url"])
    host = (urlparse(valid_url).hostname or "").strip().lower()
    _verify_public_dns(host)

    chunks: list[bytes] = []
    total = 0
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream("GET", valid_url, headers={"Accept": "application/json"}) as resp:
            if resp.status_code != 200:
                raise HTTPException(502, f"Upstream CISA KEV feed returned HTTP {resp.status_code}")
            for part in resp.iter_bytes():
                if not part:
                    continue
                total += len(part)
                if total > MAX_KEV_UPLOAD_BYTES:
                    raise HTTPException(413, f"KEV live feed response exceeds {MAX_KEV_UPLOAD_BYTES} bytes")
                chunks.append(part)

    return import_kev_catalog_bytes(
        conn,
        b"".join(chunks),
        org_id=org_id,
        actor=actor,
        source="live_feed",
    )


# ------------------------------------------------------------------ Deterministic Risk-Based Correlation

def _score_kev_match(
    *,
    due_date_str: str,
    known_ransomware_use: str,
    asset_criticality: str,
    cvss: Optional[float],
    severity: str,
    as_of_date: date,
) -> tuple[str, int, str, Optional[int]]:
    due_dt = _parse_date(due_date_str)
    if due_dt is not None:
        days_to_due: Optional[int] = (due_dt - as_of_date).days
        if days_to_due < 0:
            due_state = "overdue"
        elif days_to_due <= 7:
            due_state = "due_soon"
        else:
            due_state = "upcoming"
    else:
        days_to_due = None
        due_state = "unknown"

    ransomware_known = _norm_ransomware(known_ransomware_use) == "Known"
    crit = _norm_criticality(asset_criticality)

    score = 45
    if due_state == "overdue":
        score += 30
        if days_to_due is not None and days_to_due < -30:
            score += 5
    elif due_state == "due_soon":
        score += 20
    elif due_state == "upcoming":
        score += 10 if (days_to_due is not None and days_to_due <= 30) else 5
    else:
        score += 5

    if ransomware_known:
        score += 15

    crit_bonus = {"critical": 12, "high": 8, "medium": 4, "low": 0}.get(crit, 4)
    score += crit_bonus

    sev = _norm_severity(cvss, severity)
    sev_bonus = {"critical": 8, "high": 5, "medium": 2, "low": 0}.get(sev, 2)
    score += sev_bonus
    score = max(0, min(100, score))

    if due_state == "overdue":
        priority = "P0-Overdue"
    elif due_state == "due_soon" or ransomware_known or (crit == "critical" and score >= 65):
        priority = "P1-Immediate"
    elif crit in ("critical", "high") or score >= 60 or (days_to_due is not None and days_to_due <= 21):
        priority = "P2-Urgent"
    else:
        priority = "P3-Scheduled"

    return priority, score, due_state, days_to_due


def _load_asset_criticality_map(conn: sqlite3.Connection, org_id: int) -> dict[int, tuple[str, str]]:
    """Return {asset_id: (asset_name, normalized_criticality)} strictly scoped to org_id."""
    cols = {str(r[1]) for r in _safe_query(conn, "PRAGMA table_info(assets)", ())}
    has_crit = "criticality" in cols
    has_type = "type" in cols
    if has_crit and has_type:
        rows = _safe_query(
            conn,
            "SELECT id, name, criticality, type FROM assets WHERE org_id=?",
            (int(org_id),),
        )
        return {
            int(_row_get(r, "id", 0, 0)): (
                str(_row_get(r, "name", 1, "") or f"Asset #{_row_get(r, 'id', 0, 0)}"),
                _norm_criticality(_row_get(r, "criticality", 2, ""), _row_get(r, "type", 3, "")),
            )
            for r in rows
        }
    if has_type:
        rows = _safe_query(
            conn,
            "SELECT id, name, type FROM assets WHERE org_id=?",
            (int(org_id),),
        )
        return {
            int(_row_get(r, "id", 0, 0)): (
                str(_row_get(r, "name", 1, "") or f"Asset #{_row_get(r, 'id', 0, 0)}"),
                _norm_criticality("", _row_get(r, "type", 2, "")),
            )
            for r in rows
        }
    rows = _safe_query(conn, "SELECT id, name FROM assets WHERE org_id=?", (int(org_id),))
    return {
        int(_row_get(r, "id", 0, 0)): (
            str(_row_get(r, "name", 1, "") or f"Asset #{_row_get(r, 'id', 0, 0)}"),
            "medium",
        )
        for r in rows
    }


def _load_active_poam_links(conn: sqlite3.Connection, org_id: int) -> dict[str, int]:
    rows = _safe_query(
        conn,
        "SELECT source_key, poam_id FROM conmon_poam_links WHERE org_id=? AND status='active'",
        (int(org_id),),
    )
    out: dict[str, int] = {}
    for r in rows:
        sk = str(_row_get(r, "source_key", 0, ""))
        pid = int(_row_get(r, "poam_id", 1, 0) or 0)
        if sk and pid:
            out[sk] = pid
    return out


def build_kev_prioritization(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q_text: str = "",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Correlate org-scoped vs_findings, asset_cves, and sbom_comps against kev_catalog_entries."""
    _ensure_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.date()

    # Load KEV catalog index
    kev_rows = _safe_query(
        conn,
        "SELECT cve_id, vendor_project, product, vulnerability_name, date_added, short_description, "
        "required_action, due_date, known_ransomware_use, notes, catalog_version, imported_at, source "
        "FROM kev_catalog_entries",
        (),
    )
    kev_map: dict[str, dict[str, Any]] = {}
    latest_version = ""
    latest_import = ""
    for r in kev_rows:
        cid = str(_row_get(r, "cve_id", 0, "")).strip().upper()
        if not cid:
            continue
        ver = str(_row_get(r, "catalog_version", 10, ""))
        imp = str(_row_get(r, "imported_at", 11, ""))
        if imp >= latest_import:
            latest_import = imp
            if ver:
                latest_version = ver
        kev_map[cid] = {
            "cve_id": cid,
            "vendor_project": str(_row_get(r, "vendor_project", 1, "")),
            "product": str(_row_get(r, "product", 2, "")),
            "vulnerability_name": str(_row_get(r, "vulnerability_name", 3, "")),
            "date_added": str(_row_get(r, "date_added", 4, "")),
            "short_description": str(_row_get(r, "short_description", 5, "")),
            "required_action": str(_row_get(r, "required_action", 6, "")),
            "due_date": str(_row_get(r, "due_date", 7, "")),
            "known_ransomware_use": _norm_ransomware(_row_get(r, "known_ransomware_use", 8, "Unknown")),
            "notes": str(_row_get(r, "notes", 9, "")),
            "catalog_version": ver,
            "imported_at": imp,
            "source": str(_row_get(r, "source", 12, "manual_upload")),
        }

    org_rows = _safe_query(conn, "SELECT name FROM orgs WHERE id=?", (oid,))
    org_name = str(_row_get(org_rows[0], "name", 0, f"Org #{oid}")) if org_rows else f"Org #{oid}"

    asset_map = _load_asset_criticality_map(conn, oid)
    poam_links = _load_active_poam_links(conn, oid)

    all_items: list[dict[str, Any]] = []
    seen_asset_cve: set[tuple[int, str]] = set()
    seen_source_keys: set[str] = set()

    # 1. Correlate org-scoped vs_findings (via assets.org_id)
    vs_rows = _safe_query(
        conn,
        "SELECT f.id, COALESCE(f.asset_id, t.asset_id) AS aid, f.cve, f.pkg, f.installed, f.fixed, "
        "f.cvss, f.status "
        "FROM vs_findings f "
        "LEFT JOIN vs_targets t ON t.id = f.target_id "
        "JOIN assets a ON a.id = COALESCE(f.asset_id, t.asset_id) "
        "WHERE a.org_id = ?",
        (oid,),
    )
    for r in vs_rows:
        status = str(_row_get(r, "status", 7, "Open")).strip().lower()
        if status not in _OPEN_STATUSES:
            continue
        cve_id = str(_row_get(r, "cve", 2, "")).strip().upper()
        kev = kev_map.get(cve_id)
        if not kev:
            continue
        fid = int(_row_get(r, "id", 0, 0) or 0)
        aid = int(_row_get(r, "aid", 1, 0) or 0)
        pkg = str(_row_get(r, "pkg", 3, "") or "")
        installed = str(_row_get(r, "installed", 4, "") or "")
        fixed = str(_row_get(r, "fixed", 5, "") or "")
        raw_cvss = _row_get(r, "cvss", 6, None)
        cvss = float(raw_cvss) if raw_cvss not in ("", None) else None
        asset_name, asset_crit = asset_map.get(aid, (f"Asset #{aid}", "medium"))
        sev = _norm_severity(cvss)
        prio, score, d_state, d_rem = _score_kev_match(
            due_date_str=kev["due_date"],
            known_ransomware_use=kev["known_ransomware_use"],
            asset_criticality=asset_crit,
            cvss=cvss,
            severity=sev,
            as_of_date=as_of_date,
        )
        skey = f"kev:{cve_id}:vs:{fid}"
        if skey in seen_source_keys:
            continue
        seen_source_keys.add(skey)
        if aid:
            seen_asset_cve.add((aid, cve_id))
        poam_id = poam_links.get(skey)
        all_items.append({
            "source_key": skey,
            "org_id": oid,
            "cve_id": cve_id,
            "priority": prio,
            "risk_score": score,
            "due_date": kev["due_date"],
            "due_state": d_state,
            "days_to_due": d_rem,
            "known_ransomware_use": kev["known_ransomware_use"],
            "vendor_project": kev["vendor_project"],
            "product": kev["product"],
            "vulnerability_name": kev["vulnerability_name"],
            "required_action": kev["required_action"],
            "source_type": "vs_findings",
            "source_id": str(fid),
            "asset_id": aid or None,
            "asset_name": asset_name,
            "asset_criticality": asset_crit,
            "package_name": pkg,
            "installed_version": installed,
            "fixed_version": fixed,
            "cvss": cvss,
            "severity": sev,
            "poam_promoted": bool(poam_id),
            "poam_id": poam_id,
        })

    # 2. Correlate org-scoped asset_cves (deduped against vs_findings for same asset+CVE)
    ac_rows = _safe_query(
        conn,
        "SELECT ac.asset_id, ac.cve_id, ac.status, c.cvss, c.severity "
        "FROM asset_cves ac "
        "JOIN assets a ON a.id = ac.asset_id "
        "LEFT JOIN cves c ON UPPER(c.cve_id) = UPPER(ac.cve_id) "
        "WHERE a.org_id = ?",
        (oid,),
    )
    for r in ac_rows:
        status = str(_row_get(r, "status", 2, "Open")).strip().lower()
        if status not in _OPEN_STATUSES:
            continue
        aid = int(_row_get(r, "asset_id", 0, 0) or 0)
        cve_id = str(_row_get(r, "cve_id", 1, "")).strip().upper()
        if (aid, cve_id) in seen_asset_cve:
            continue
        kev = kev_map.get(cve_id)
        if not kev:
            continue
        raw_cvss = _row_get(r, "cvss", 3, None)
        cvss = float(raw_cvss) if raw_cvss not in ("", None) else None
        raw_sev = str(_row_get(r, "severity", 4, "") or "")
        asset_name, asset_crit = asset_map.get(aid, (f"Asset #{aid}", "medium"))
        sev = _norm_severity(cvss, raw_sev)
        prio, score, d_state, d_rem = _score_kev_match(
            due_date_str=kev["due_date"],
            known_ransomware_use=kev["known_ransomware_use"],
            asset_criticality=asset_crit,
            cvss=cvss,
            severity=sev,
            as_of_date=as_of_date,
        )
        skey = f"kev:{cve_id}:asset:{aid}"
        if skey in seen_source_keys:
            continue
        seen_source_keys.add(skey)
        seen_asset_cve.add((aid, cve_id))
        poam_id = poam_links.get(skey)
        all_items.append({
            "source_key": skey,
            "org_id": oid,
            "cve_id": cve_id,
            "priority": prio,
            "risk_score": score,
            "due_date": kev["due_date"],
            "due_state": d_state,
            "days_to_due": d_rem,
            "known_ransomware_use": kev["known_ransomware_use"],
            "vendor_project": kev["vendor_project"],
            "product": kev["product"],
            "vulnerability_name": kev["vulnerability_name"],
            "required_action": kev["required_action"],
            "source_type": "asset_cves",
            "source_id": f"{aid}:{cve_id}",
            "asset_id": aid or None,
            "asset_name": asset_name,
            "asset_criticality": asset_crit,
            "package_name": kev["product"],
            "installed_version": "",
            "fixed_version": "",
            "cvss": cvss,
            "severity": sev,
            "poam_promoted": bool(poam_id),
            "poam_id": poam_id,
        })

    # 3. Correlate org-scoped SBOM components (sbom_comps + sbom_docs)
    sbom_rows = _safe_query(
        conn,
        "SELECT d.id, d.product, d.version, c.name, c.version, c.vulns, vo.criticality "
        "FROM sbom_comps c "
        "JOIN sbom_docs d ON d.id = c.doc_id "
        "LEFT JOIN vrisk_org vo ON vo.org_id = d.org_id AND vo.vendor_id = d.vendor_id "
        "WHERE d.org_id = ?",
        (oid,),
    )
    for r in sbom_rows:
        doc_id = int(_row_get(r, "id", 0, 0) or 0)
        prod = str(_row_get(r, "product", 1, "") or f"SBOM #{doc_id}")
        comp_name = str(_row_get(r, "name", 3, "") or "")
        comp_ver = str(_row_get(r, "version", 4, "") or "")
        vulns_raw = str(_row_get(r, "vulns", 5, "") or "")
        vcrit = _row_get(r, "criticality", 6, "")
        if not vulns_raw:
            continue
        found_cves = sorted({m.upper() for m in CVE_FIND_RE.findall(vulns_raw)})
        for cve_id in found_cves:
            kev = kev_map.get(cve_id)
            if not kev:
                continue
            asset_crit = _norm_criticality(vcrit)
            sev = "high"
            prio, score, d_state, d_rem = _score_kev_match(
                due_date_str=kev["due_date"],
                known_ransomware_use=kev["known_ransomware_use"],
                asset_criticality=asset_crit,
                cvss=None,
                severity=sev,
                as_of_date=as_of_date,
            )
            skey = f"kev:{cve_id}:sbom:{doc_id}:{comp_name}"[:140]
            if skey in seen_source_keys:
                continue
            seen_source_keys.add(skey)
            poam_id = poam_links.get(skey)
            all_items.append({
                "source_key": skey,
                "org_id": oid,
                "cve_id": cve_id,
                "priority": prio,
                "risk_score": score,
                "due_date": kev["due_date"],
                "due_state": d_state,
                "days_to_due": d_rem,
                "known_ransomware_use": kev["known_ransomware_use"],
                "vendor_project": kev["vendor_project"],
                "product": kev["product"],
                "vulnerability_name": kev["vulnerability_name"],
                "required_action": kev["required_action"],
                "source_type": "sbom_comps",
                "source_id": f"{doc_id}:{comp_name}",
                "asset_id": None,
                "asset_name": prod,
                "asset_criticality": asset_crit,
                "package_name": comp_name,
                "installed_version": comp_ver,
                "fixed_version": "",
                "cvss": None,
                "severity": sev,
                "poam_promoted": bool(poam_id),
                "poam_id": poam_id,
            })

    # Enrich all correlated KEV items with cached FIRST EPSS scores (offline-safe)
    epss_rows = _safe_query(conn, "SELECT cve_id, epss, percentile FROM kev_epss_scores", ())
    epss_map = {
        str(_row_get(r, "cve_id", 0, "")).upper(): (
            round(float(_row_get(r, "epss", 1, 0.0) or 0.0), 5),
            round(float(_row_get(r, "percentile", 2, 0.0) or 0.0), 5),
        )
        for r in epss_rows
    }
    for item in all_items:
        ep = epss_map.get(item["cve_id"])
        item["epss_score"] = ep[0] if ep else None
        item["epss_percentile"] = ep[1] if ep else None

    # Deterministic sort: P0 > P1 > P2 > P3, then risk_score desc, days_to_due asc, cve_id, source_key
    all_items.sort(
        key=lambda x: (
            _PRIORITY_RANK.get(x["priority"], 99),
            -int(x["risk_score"]),
            x["days_to_due"] if x["days_to_due"] is not None else 999999,
            x["cve_id"],
            x["source_key"],
        )
    )

    # Apply filters
    p_flt = (priority or "").strip()
    d_flt = (due_state or "").strip().lower()
    r_flt = (ransomware or "").strip().lower()
    q_flt = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for item in all_items:
        if p_flt and item["priority"] != p_flt:
            continue
        if d_flt and item["due_state"] != d_flt:
            continue
        if r_flt and item["known_ransomware_use"].lower() != r_flt:
            continue
        if q_flt:
            hay = " ".join(
                str(item.get(k) or "")
                for k in ("cve_id", "vendor_project", "product", "vulnerability_name", "asset_name", "package_name")
            ).lower()
            if q_flt not in hay:
                continue
        filtered.append(item)

    by_priority = {p: 0 for p in VALID_PRIORITIES}
    overdue_count = 0
    due_soon_count = 0
    ransomware_count = 0
    promoted_count = 0
    for item in all_items:
        by_priority[item["priority"]] = by_priority.get(item["priority"], 0) + 1
        if item["due_state"] == "overdue":
            overdue_count += 1
        elif item["due_state"] == "due_soon":
            due_soon_count += 1
        if item["known_ransomware_use"] == "Known":
            ransomware_count += 1
        if item["poam_promoted"]:
            promoted_count += 1

    # Recent import runs for org
    run_rows = _safe_query(
        conn,
        "SELECT id, source, catalog_version, entry_count, sha256, actor, created_at "
        "FROM kev_import_runs WHERE org_id=? ORDER BY id DESC LIMIT 10",
        (oid,),
    )
    import_runs = [
        {
            "id": int(_row_get(r, "id", 0, 0)),
            "source": str(_row_get(r, "source", 1, "")),
            "catalog_version": str(_row_get(r, "catalog_version", 2, "")),
            "entry_count": int(_row_get(r, "entry_count", 3, 0)),
            "sha256": str(_row_get(r, "sha256", 4, "")),
            "actor": str(_row_get(r, "actor", 5, "")),
            "created_at": str(_row_get(r, "created_at", 6, "")),
        }
        for r in run_rows
    ]

    summary = {
        "org_id": oid,
        "org_name": org_name,
        "as_of": as_of_date.isoformat(),
        "catalog_entries": len(kev_map),
        "catalog_version": latest_version or "none",
        "catalog_imported_at": latest_import,
        "total_matched": len(all_items),
        "filtered_matched": len(filtered),
        "overdue_count": overdue_count,
        "due_soon_count": due_soon_count,
        "ransomware_count": ransomware_count,
        "promoted_count": promoted_count,
        "unpromoted_count": len(all_items) - promoted_count,
        "by_priority": by_priority,
    }
    return {
        "summary": summary,
        "items": filtered,
        "all_items": all_items,
        "import_runs": import_runs,
    }


def load_org_kev_prioritization(
    org_id: int,
    *,
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q_text: str = "",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    with _db.conn() as c:
        return build_kev_prioritization(
            c,
            org_id,
            priority=priority,
            due_state=due_state,
            ransomware=ransomware,
            q_text=q_text,
            as_of=as_of,
        )


# ------------------------------------------------------------------ 1-Click POA&M Promotion via ConMon SLA Engine

def promote_kev_findings_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    source_keys: Optional[list[str]] = None,
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Idempotently promote matched KEV findings into poam_items using ConMon SLA policy & BOD 22-01 due dates."""
    _ensure_schema(conn)
    conmon._ensure_action_loop_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    policy = conmon.get_conmon_sla_policy(conn, oid)
    data = build_kev_prioritization(conn, oid, as_of=now_dt)
    candidates = data["all_items"]
    if source_keys is not None:
        wanted = {str(k).strip() for k in source_keys if str(k).strip()}
        candidates = [c for c in candidates if c["source_key"] in wanted]

    existing_rows = _safe_query(
        conn,
        "SELECT source_key FROM conmon_poam_links WHERE org_id=?",
        (oid,),
    )
    existing_keys = {str(_row_get(r, "source_key", 0, "")) for r in existing_rows}

    promoted_items: list[dict[str, Any]] = []
    skipped_existing = 0
    plan_id: Optional[int] = None
    next_seq = 0

    for cand in candidates:
        skey = cand["source_key"]
        if skey in existing_keys:
            skipped_existing += 1
            continue

        sev = "critical" if cand["priority"] in ("P0-Overdue", "P1-Immediate") or cand["severity"] == "critical" else "high"
        sla_days = conmon._sla_days_for_severity(policy, sev)
        sla_due_date = (now_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")
        kev_due_dt = _parse_date(cand["due_date"])
        if kev_due_dt is not None:
            kev_due_str = kev_due_dt.isoformat()
            effective_due_date = min(kev_due_str, sla_due_date)
        else:
            effective_due_date = sla_due_date

        if plan_id is None:
            plan_id = conmon._ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        title = f"{cand['cve_id']} ({cand['priority']}) on {cand['asset_name']}: {cand['vulnerability_name'] or cand['product']}"[:240]
        detail = (
            f"CISA KEV {cand['cve_id']} | Due: {cand['due_date'] or 'N/A'} | "
            f"Ransomware: {cand['known_ransomware_use']} | Asset Criticality: {cand['asset_criticality']} | "
            f"Action: {cand['required_action'] or 'Apply vendor mitigation per CISA BOD 22-01'}"
        )[:600]
        finding_id = int(cand["source_id"]) if cand["source_type"] == "vs_findings" and str(cand["source_id"]).isdigit() else None

        cur = conn.execute(
            "INSERT INTO poam_items("
            "plan_id, org_id, item_key, weakness, security_control, poc, resources, "
            "scheduled_completion, milestones, identified_by, risk_level, status, comments, "
            "asset_id, finding_id, created, updated, created_by"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_id,
                oid,
                item_key,
                title,
                "RA-5 / SI-2",
                str(actor or "system"),
                "Vulnerability Management Team",
                effective_due_date,
                f"Promoted from CISA KEV {skey} (KEV due={cand['due_date'] or 'n/a'}, ConMon SLA={sla_days}d)",
                "CISA KEV Prioritization",
                conmon._poam_risk_label(sev),
                "Ongoing",
                detail,
                cand["asset_id"],
                finding_id,
                as_of_iso,
                as_of_iso,
                str(actor or "system"),
            ),
        )
        poam_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO conmon_poam_links("
            "org_id, source_key, source_table, source_id, poam_id, severity, title, status, promoted_by, promoted_at"
            ") VALUES(?,?,?,?,?,?,?,'active',?,?)",
            (
                oid,
                skey,
                cand["source_type"],
                str(cand["source_id"]),
                poam_id,
                sev,
                title,
                str(actor or "system"),
                as_of_iso,
            ),
        )
        existing_keys.add(skey)
        promoted_items.append({
            "source_key": skey,
            "cve_id": cand["cve_id"],
            "poam_id": poam_id,
            "item_key": item_key,
            "due_date": effective_due_date,
            "kev_due_date": cand["due_date"],
            "sla_due_date": sla_due_date,
            "sla_days": sla_days,
            "severity": sev,
        })

    if promoted_items:
        _record_kev_audit(
            conn,
            oid,
            actor,
            f"Promoted {len(promoted_items)} CISA KEV finding(s) to POA&M (skipped={skipped_existing})",
            as_of_iso,
        )

    return {
        "org_id": oid,
        "promoted": len(promoted_items),
        "skipped_existing": skipped_existing,
        "items": promoted_items,
    }


# ------------------------------------------------------------------ Formula-safe CSV & SHA-256 JSON exports

def build_kev_priority_csv(
    org_id: int,
    *,
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q_text: str = "",
) -> str:
    res = load_org_kev_prioritization(
        org_id,
        priority=priority,
        due_state=due_state,
        ransomware=ransomware,
        q_text=q_text,
    )
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = [c[0] for c in COLS_KEV_PRIORITY]
    w.writerow(cols)
    for row in res["items"]:
        w.writerow([_csv_safe(row.get(c, "")) for c in cols])
    return buf.getvalue()


def build_kev_priority_json(
    org_id: int,
    *,
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q_text: str = "",
) -> str:
    res = load_org_kev_prioritization(
        org_id,
        priority=priority,
        due_state=due_state,
        ransomware=ransomware,
        q_text=q_text,
    )
    payload: dict[str, Any] = {
        "summary": res["summary"],
        "items": [{k: item.get(k) for k in KEEP_KEV_PRIORITY} for item in res["items"]],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


# ------------------------------------------------------------------ UI Routes (/security/kev-priority)

def _active_org(u: dict[str, Any], roles: tuple[str, ...] = READ_ROLES) -> int:
    require(u, *roles)
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted({int(o) for o in (ten.view_orgs(u) or ())})
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _can_manage(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    groups = set(u.get("groups") or ())
    return any(r in groups for r in MANAGE_ROLES)


@router.get("/security/kev-priority", response_class=HTMLResponse)
def ui_kev_priority(
    request: Request,
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q: str = "",
    msg: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    p_clean = priority.strip() if priority.strip() in VALID_PRIORITIES else ""
    d_clean = due_state.strip().lower() if due_state.strip().lower() in VALID_DUE_STATES else ""
    r_clean = ransomware.strip().lower() if ransomware.strip().lower() in VALID_RANSOMWARE else ""
    q_clean = q.strip()[:120]

    with _db.conn() as c:
        data = build_kev_prioritization(
            c,
            org_id,
            priority=p_clean,
            due_state=d_clean,
            ransomware=r_clean,
            q_text=q_clean,
        )
        feed_cfg = get_kev_feed_config(c, org_id)
        sla_policy = conmon.get_conmon_sla_policy(c, org_id)

    return render(
        request,
        "kev_priority.html",
        u,
        summary=data["summary"],
        items=data["items"],
        import_runs=data["import_runs"],
        feed_cfg=feed_cfg,
        sla_policy=sla_policy,
        can_manage=_can_manage(u),
        filter_priority=p_clean,
        filter_due_state=d_clean,
        filter_ransomware=r_clean,
        filter_q=q_clean,
        msg=msg,
    )


@router.post("/security/kev-priority/import")
async def ui_kev_import(
    file: UploadFile = File(...),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    raw = await sec.read_upload_limited(file, max_bytes=MAX_KEV_UPLOAD_BYTES, allow_ext={".json"})
    try:
        with _db.conn() as c:
            res = import_kev_catalog_bytes(c, raw, org_id=org_id, actor=actor, source="manual_upload")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return go(
        "/security/kev-priority",
        f"Imported CISA KEV catalog {res['catalog_version']} ({res['entry_count']} CVEs, SHA-256 {res['sha256'][:12]})",
    )


@router.post("/security/kev-priority/feed-config")
def ui_kev_feed_config(
    live_feed_enabled: str = Form(""),
    feed_url: str = Form(DEFAULT_KEV_FEED_URL),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    enabled = str(live_feed_enabled or "").strip().lower() in ("1", "true", "on", "yes")
    try:
        with _db.conn() as c:
            cfg = save_kev_feed_config(
                c,
                org_id,
                live_feed_enabled=enabled,
                feed_url=feed_url,
                actor=actor,
            )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    state = "enabled" if cfg["live_feed_enabled"] else "disabled"
    return go("/security/kev-priority", f"CISA KEV live feed {state}")


@router.post("/security/kev-priority/sync")
def ui_kev_sync(u=Depends(user)):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    try:
        with _db.conn() as c:
            res = sync_kev_live_feed(c, org_id, actor=actor)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return go(
        "/security/kev-priority",
        f"Synced live CISA KEV catalog {res['catalog_version']} ({res['entry_count']} CVEs)",
    )


@router.post("/security/kev-priority/promote")
def ui_kev_promote(
    source_key: str = Form(""),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    keys = [source_key.strip()] if source_key.strip() else None
    with _db.conn() as c:
        res = promote_kev_findings_to_poam(c, org_id, actor=actor, source_keys=keys)
    return go(
        "/security/kev-priority",
        f"Promoted {res['promoted']} KEV finding(s) to POA&M ({res['skipped_existing']} already linked)",
    )


@router.get("/security/kev-priority/export.csv")
def ui_kev_export_csv(
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    p_clean = priority.strip() if priority.strip() in VALID_PRIORITIES else ""
    d_clean = due_state.strip().lower() if due_state.strip().lower() in VALID_DUE_STATES else ""
    r_clean = ransomware.strip().lower() if ransomware.strip().lower() in VALID_RANSOMWARE else ""
    q_clean = q.strip()[:120]
    data = build_kev_priority_csv(
        org_id,
        priority=p_clean,
        due_state=d_clean,
        ransomware=r_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported CISA KEV prioritization CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-kev-priority-org{org_id}.csv"'},
    )


@router.get("/security/kev-priority/export.json")
def ui_kev_export_json(
    priority: str = "",
    due_state: str = "",
    ransomware: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    p_clean = priority.strip() if priority.strip() in VALID_PRIORITIES else ""
    d_clean = due_state.strip().lower() if due_state.strip().lower() in VALID_DUE_STATES else ""
    r_clean = ransomware.strip().lower() if ransomware.strip().lower() in VALID_RANSOMWARE else ""
    q_clean = q.strip()[:120]
    data = build_kev_priority_json(
        org_id,
        priority=p_clean,
        due_state=d_clean,
        ransomware=r_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported CISA KEV prioritization JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-kev-priority-org{org_id}.json"'},
    )


# ------------------------------------------------------------------ Integrator REST API

@router.get("/api/v1/security/kev-priority")
def api_security_kev_priority(
    request: Request,
    priority: Optional[str] = None,
    due_state: Optional[str] = None,
    ransomware: Optional[str] = None,
    org_id: Optional[int] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "vulns:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    p_clean = (priority or "").strip()
    if p_clean and p_clean not in VALID_PRIORITIES:
        raise ApiError(
            400,
            "invalid_parameter",
            "priority must be 'P0-Overdue', 'P1-Immediate', 'P2-Urgent', or 'P3-Scheduled'",
        )
    d_clean = (due_state or "").strip().lower()
    if d_clean and d_clean not in VALID_DUE_STATES:
        raise ApiError(
            400,
            "invalid_parameter",
            "due_state must be 'overdue', 'due_soon', 'upcoming', or 'unknown'",
        )
    r_clean = (ransomware or "").strip().lower()
    if r_clean and r_clean not in VALID_RANSOMWARE:
        raise ApiError(400, "invalid_parameter", "ransomware must be 'known' or 'unknown'")
    q_clean = (q or "").strip()[:120]

    res = load_org_kev_prioritization(
        target_org,
        priority=p_clean,
        due_state=d_clean,
        ransomware=r_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(request, tok, "kev_priority", res["items"], COLS_KEV_PRIORITY, KEEP_KEV_PRIORITY)
    payload = json.loads(resp.body)
    payload["summary"] = res["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


def sync_epss_scores(
    cve_ids: list[str],
    *,
    org_id: int,
    actor: str = "system",
    transport=None,
) -> dict[str, Any]:
    """Opt-in FIRST EPSS v1 batch score sync (https://api.first.org/data/v1/epss).

    Respects kev_feed_config.live_feed_enabled so air-gapped deployments never make
    outbound calls unless explicitly enabled by an admin.
    """
    with _db.conn() as conn:
        _ensure_schema(conn)
        cfg = conn.execute(
            "SELECT live_feed_enabled FROM kev_feed_config WHERE org_id=?",
            (int(org_id),),
        ).fetchone()
        if not cfg or not int(_row_get(cfg, "live_feed_enabled", 0, 0)):
            return {
                "ok": False,
                "synced": 0,
                "error": "Live KEV/EPSS feed is disabled (off by default for air-gapped safety)",
            }

    clean = sorted({
        c.strip().upper()
        for c in (cve_ids or [])
        if isinstance(c, str) and CVE_EXACT_RE.match(c.strip().upper())
    })
    if not clean:
        return {"ok": True, "synced": 0, "scores": {}}

    fetched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scores: dict[str, dict[str, Any]] = {}
    with httpx.Client(timeout=15.0, follow_redirects=False, transport=transport) as cli:
        for i in range(0, len(clean), 50):
            batch = clean[i:i + 50]
            r = cli.get(
                DEFAULT_EPSS_API_URL,
                params={"cve": ",".join(batch)},
                headers={"Accept": "application/json"},
            )
            if r.status_code != 200:
                return {"ok": False, "synced": len(scores), "error": f"FIRST EPSS HTTP {r.status_code}", "http_status": r.status_code}
            data = (r.json() or {}).get("data") or []
            for row in data:
                cid = str(row.get("cve") or "").strip().upper()
                if not CVE_EXACT_RE.match(cid):
                    continue
                try:
                    epss_val = round(float(row.get("epss") or 0.0), 5)
                    pct_val = round(float(row.get("percentile") or 0.0), 5)
                except (TypeError, ValueError):
                    continue
                sdate = str(row.get("date") or "")[:32]
                scores[cid] = {"epss": epss_val, "percentile": pct_val, "date": sdate}

    with _db.conn() as conn:
        _ensure_schema(conn)
        for cid, info in scores.items():
            conn.execute(
                """INSERT INTO kev_epss_scores(cve_id, epss, percentile, score_date, fetched_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(cve_id) DO UPDATE SET
                     epss=excluded.epss,
                     percentile=excluded.percentile,
                     score_date=excluded.score_date,
                     fetched_at=excluded.fetched_at""",
                (cid, info["epss"], info["percentile"], info["date"], fetched_at),
            )
        conn.commit()
    return {"ok": True, "synced": len(scores), "scores": scores, "fetched_at": fetched_at, "actor": actor}


@router.post("/security/kev-priority/sync-epss")
def kev_sync_epss_post(request: Request, u: dict = Depends(user)):
    require(u, *MANAGE_ROLES)
    oid = int(u.get("org_id") or 1)
    res_kev = load_org_kev_prioritization(oid)
    cves = sorted({item["cve_id"] for item in res_kev.get("items") or []})
    out = sync_epss_scores(cves, org_id=oid, actor=str(u.get("username") or "admin"))
    audit(u, "kev.sync_epss", f"ok={out.get('ok')} synced={out.get('synced', 0)}")
    if not out.get("ok"):
        return go("/security/kev-priority?err=" + str(out.get("error") or "EPSS sync failed"))
    return go(f"/security/kev-priority?msg=Synced+FIRST+EPSS+scores+for+{out.get('synced', 0)}+CVE(s)")


def audit_kev_patch_sla_compliance(
    org_id: int = 1,
    max_catalog_age_days: int = 14,
) -> dict[str, Any]:
    """CISA BOD 22-01, NIST SP 800-53 RA-5 / SI-2 / CA-5 & FedRAMP KEV Patch-SLA Compliance Auditor."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_catalog_age_days = max(1, min(int(max_catalog_age_days or 14), 365))

    try:
        data = load_org_kev_prioritization(int(org_id or 1))
        s = data.get("summary") or {}
    except Exception:
        s = {
            "catalog_entries": 0,
            "catalog_version": "none",
            "catalog_imported_at": "",
            "total_matched": 0,
            "overdue_count": 0,
            "due_soon_count": 0,
            "ransomware_count": 0,
            "unpromoted_count": 0,
        }

    overdue = int(s.get("overdue_count") or 0)
    due_soon = int(s.get("due_soon_count") or 0)
    ransomware = int(s.get("ransomware_count") or 0)
    unpromoted = int(s.get("unpromoted_count") or 0)
    total_matched = int(s.get("total_matched") or 0)
    cat_entries = int(s.get("catalog_entries") or 0)
    cat_ts = str(s.get("catalog_imported_at") or "").strip()

    findings: list[dict[str, Any]] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    if overdue > 0:
        _add(
            "critical",
            "CISA BOD 22-01 / NIST SI-2",
            "KEV_BOD2201_OVERDUE",
            f"org:{org_id}:kev-overdue",
            f"{overdue} matched CISA KEV vulnerability finding(s) are past their mandatory remediation due date.",
            "Patch or isolate affected assets immediately and document compensating controls in POA&M.",
        )

    if ransomware > 0:
        _add(
            "critical",
            "CISA BOD 22-01 / NIST RA-5",
            "KEV_RANSOMWARE_ACTIVE_EXPOSURE",
            f"org:{org_id}:kev-ransomware",
            f"{ransomware} matched CISA KEV finding(s) are associated with known ransomware campaigns.",
            "Prioritize emergency out-of-band patching and verify EDR/network containment on affected hosts.",
        )

    if due_soon > 0:
        _add(
            "high",
            "NIST SI-2 / FedRAMP RA-5",
            "KEV_DUE_SOON_WINDOW",
            f"org:{org_id}:kev-due-soon",
            f"{due_soon} matched CISA KEV finding(s) are approaching their BOD 22-01 due date.",
            "Schedule remediation inside the next maintenance window to avoid SLA breach.",
        )

    if unpromoted > 0:
        _add(
            "medium",
            "NIST CA-5 / ConMon",
            "KEV_UNPROMOTED_POAM_GAP",
            f"org:{org_id}:kev-poam",
            f"{unpromoted} matched KEV finding(s) have not been promoted to tracked POA&M items.",
            "Use 1-click KEV-to-POA&M promotion so ConMon SLA tracking and executive milestones stay current.",
        )

    if cat_entries > 0 and cat_ts:
        try:
            dt_imp = datetime.fromisoformat(cat_ts.replace("Z", "+00:00"))
            if dt_imp.tzinfo is None:
                dt_imp = dt_imp.replace(tzinfo=timezone.utc)
            age_d = (now_dt - dt_imp).total_seconds() / 86400.0
            if age_d > max_catalog_age_days:
                _add(
                    "low",
                    "NIST RA-5 / SI-5",
                    "KEV_CATALOG_STALE",
                    f"org:{org_id}:kev-catalog",
                    f"CISA KEV catalog was last imported {round(age_d, 1)} days ago (max {max_catalog_age_days} days).",
                    "Refresh the offline or live CISA KEV catalog JSON to stay current with new actively exploited CVEs.",
                )
        except Exception:
            pass

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        sev: sum(1 for f in findings if f["severity"] == sev)
        for sev in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "CISA BOD 22-01 (Known Exploited Vulnerabilities)",
            "NIST SP 800-53 RA-5 / SI-2 / CA-5",
            "FedRAMP High & ConMon Vulnerability SLA",
        ],
        "thresholds": {
            "org_id": int(org_id or 1),
            "max_catalog_age_days": max_catalog_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "catalog_entries": cat_entries,
            "total_matched": total_matched,
            "overdue_count": overdue,
            "due_soon_count": due_soon,
            "ransomware_count": ransomware,
            "unpromoted_count": unpromoted,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _kev_patch_sla_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# CISA BOD 22-01 KEV Patch-SLA & POA&M Compliance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **KEV Exposure:** matched={s['total_matched']}, overdue={s['overdue_count']}, ransomware={s['ransomware_count']}, due_soon={s['due_soon_count']}, unpromoted_poam={s['unpromoted_count']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | BOD 22-01 / RA-5 | CLEAN | kev | Zero overdue CISA KEV, ransomware exposure, or unpromoted POA&M findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/kev-patch-sla-audit")
def api_kev_patch_sla_audit(
    request: Request,
    org_id: int = 1,
    max_catalog_age_days: int = 14,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_kev_patch_sla_compliance(
        org_id=org_id,
        max_catalog_age_days=max_catalog_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_kev_patch_sla_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
