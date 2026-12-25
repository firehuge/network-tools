"""End-of-Life (EoL) & OS/Firmware Lifecycle Risk Radar.

Offline-first EoL catalog importer (manual JSON upload for air-gapped sites + optional
SSRF-safe endoflife.date JSON sync strictly OFF by default) correlating MMIT's org-scoped
assets (OS/firmware/platform) and SBOM components against lifecycle dates to classify
Already EoL, <= 90d, <= 180d, and Supported inventory, with 1-click promotion into
poam_items via the ConMon SLA engine, strict-CSP UI, formula-safe exports, and
/api/v1/assets/eol-radar.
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

READ_ROLES = ("Server", "ISSO", "Auditor", "Network", "Finance")
MANAGE_ROLES = ("Server", "ISSO", "Network")

MAX_EOL_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap for air-gapped JSON uploads & feed responses
DEFAULT_EOL_FEED_BASE_URL = "https://endoflife.date/api"
DEFAULT_EOL_PRODUCTS_CSV = (
    "ubuntu,rocky-linux,rhel,debian,windows-server,python,nodejs,postgresql,pan-os,fortios,junos"
)
ALLOWED_EOL_HOSTS = frozenset({"endoflife.date"})

PRODUCT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
CYCLE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
VER_TOKEN_RE = re.compile(r"(?:v)?(\d+(?:\.\d+){0,3}(?:\s*r\d+)?)", re.IGNORECASE)

VALID_CATEGORIES = ("os", "firmware", "runtime", "database", "package", "other")
VALID_BUCKETS = ("already_eol", "eol_90d", "eol_180d", "supported")
VALID_BUCKET_FILTERS = VALID_BUCKETS + ("at_risk",)
VALID_SOURCE_TYPES = ("asset", "sbom")

_BUCKET_RANK = {
    "already_eol": 0,
    "eol_90d": 1,
    "eol_180d": 2,
    "supported": 3,
}

_CRIT_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_CATEGORY_MAP: dict[str, str] = {
    "ubuntu": "os",
    "debian": "os",
    "rhel": "os",
    "rocky-linux": "os",
    "almalinux": "os",
    "centos": "os",
    "windows-server": "os",
    "windows": "os",
    "sles": "os",
    "oracle-linux": "os",
    "freebsd": "os",
    "macos": "os",
    "fedora": "os",
    "alpine": "os",
    "pan-os": "firmware",
    "fortios": "firmware",
    "junos": "firmware",
    "ios-xe": "firmware",
    "nx-os": "firmware",
    "asa": "firmware",
    "ftd": "firmware",
    "pfsense": "firmware",
    "routeros": "firmware",
    "vyos": "firmware",
    "big-ip": "firmware",
    "esxi": "firmware",
    "python": "runtime",
    "nodejs": "runtime",
    "java": "runtime",
    "openjdk": "runtime",
    "dotnet": "runtime",
    "go": "runtime",
    "php": "runtime",
    "ruby": "runtime",
    "rust": "runtime",
    "postgresql": "database",
    "mysql": "database",
    "mariadb": "database",
    "mongodb": "database",
    "redis": "database",
    "mssql": "database",
    "oracle-database": "database",
    "sqlite": "database",
    "nginx": "package",
    "apache": "package",
    "openssl": "package",
    "kubernetes": "package",
    "docker-engine": "package",
    "haproxy": "package",
    "tomcat": "package",
    "spring-boot": "package",
}

# Ordered longest/most-specific alias first for deterministic matching
_PRODUCT_ALIASES: tuple[tuple[str, str], ...] = (
    ("microsoft windows server", "windows-server"),
    ("windows server", "windows-server"),
    ("windows-server", "windows-server"),
    ("red hat enterprise linux", "rhel"),
    ("oracle linux", "oracle-linux"),
    ("rocky linux", "rocky-linux"),
    ("rocky-linux", "rocky-linux"),
    ("alma linux", "almalinux"),
    ("almalinux", "almalinux"),
    ("firepower threat defense", "ftd"),
    ("cisco ios xe", "ios-xe"),
    ("vmware esxi", "esxi"),
    ("docker engine", "docker-engine"),
    ("spring boot", "spring-boot"),
    ("palo alto", "pan-os"),
    ("ios-xe", "ios-xe"),
    ("ios xe", "ios-xe"),
    ("nx-os", "nx-os"),
    ("pan-os", "pan-os"),
    ("panos", "pan-os"),
    ("fortigate", "fortios"),
    ("fortios", "fortios"),
    ("fortinet", "fortios"),
    ("juniper", "junos"),
    ("junos", "junos"),
    ("mikrotik", "routeros"),
    ("routeros", "routeros"),
    ("pfsense", "pfsense"),
    ("big-ip", "big-ip"),
    ("bigip", "big-ip"),
    ("vyos", "vyos"),
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("centos", "centos"),
    ("redhat", "rhel"),
    ("rhel", "rhel"),
    ("rocky", "rocky-linux"),
    ("fedora", "fedora"),
    ("alpine", "alpine"),
    ("freebsd", "freebsd"),
    ("sles", "sles"),
    ("esxi", "esxi"),
    ("postgresql", "postgresql"),
    ("postgres", "postgresql"),
    ("mariadb", "mariadb"),
    ("mongodb", "mongodb"),
    ("mysql", "mysql"),
    ("redis", "redis"),
    ("mssql", "mssql"),
    ("cpython", "python"),
    ("python", "python"),
    ("node.js", "nodejs"),
    ("nodejs", "nodejs"),
    ("openjdk", "openjdk"),
    ("dotnet", "dotnet"),
    (".net", "dotnet"),
    ("golang", "go"),
    ("openssl", "openssl"),
    ("kubernetes", "kubernetes"),
    ("haproxy", "haproxy"),
    ("tomcat", "tomcat"),
    ("apache", "apache"),
    ("nginx", "nginx"),
    ("ruby", "ruby"),
    ("php", "php"),
    ("ftd", "ftd"),
    ("asa", "asa"),
    ("windows", "windows"),
    ("node", "nodejs"),
)

_ORG_TABLES = ("eol_import_runs", "eol_feed_config")

SCHEMA = """
CREATE TABLE IF NOT EXISTS eol_catalog_entries(
    product TEXT NOT NULL,
    cycle TEXT NOT NULL,
    display_name TEXT DEFAULT '',
    category TEXT DEFAULT 'other',
    release_date TEXT DEFAULT '',
    eol_date TEXT DEFAULT '',
    support_date TEXT DEFAULT '',
    lts INTEGER DEFAULT 0,
    latest_version TEXT DEFAULT '',
    source TEXT DEFAULT 'manual_upload',
    imported_at TEXT NOT NULL,
    PRIMARY KEY(product, cycle)
);
CREATE TABLE IF NOT EXISTS eol_import_runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'manual_upload',
    product_count INTEGER NOT NULL DEFAULT 0,
    entry_count INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    actor TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eol_import_runs_org ON eol_import_runs(org_id, id DESC);
CREATE TABLE IF NOT EXISTS eol_feed_config(
    org_id INTEGER PRIMARY KEY,
    live_feed_enabled INTEGER NOT NULL DEFAULT 0,
    products_csv TEXT NOT NULL DEFAULT 'ubuntu,rocky-linux,rhel,debian,windows-server,python,nodejs,postgresql,pan-os,fortios,junos',
    feed_base_url TEXT NOT NULL DEFAULT 'https://endoflife.date/api',
    updated_by TEXT DEFAULT '',
    updated_at TEXT NOT NULL
);
"""

COLS_EOL_RADAR = (
    ("source_key", "Unique org-scoped EoL match key used for POA&M deduplication", "text"),
    ("org_id", "Organization ID", "int"),
    ("source_type", "Inventory source (asset or sbom)", "text"),
    ("source_id", "Source asset ID or SBOM document/component reference", "text"),
    ("asset_id", "Linked asset ID when source_type is asset", "int"),
    ("asset_name", "Asset name or SBOM product name", "text"),
    ("asset_criticality", "Normalized asset criticality (critical, high, medium, low)", "text"),
    ("component_name", "Matched OS/firmware string or SBOM component name", "text"),
    ("detected_version", "Detected OS, firmware, or component version", "text"),
    ("product", "Normalized EoL catalog product slug", "text"),
    ("display_name", "Human-readable product name", "text"),
    ("category", "Product category (os, firmware, runtime, database, package, other)", "text"),
    ("cycle", "Matched product release cycle", "text"),
    ("eol_date", "End-of-life date (YYYY-MM-DD, true, or false)", "text"),
    ("support_date", "Active support end date if available", "text"),
    ("latest_version", "Latest version in the matched cycle", "text"),
    ("lts", "Whether the matched cycle is Long-Term Support", "bool"),
    ("days_until_eol", "Days until EoL (negative if past EoL, null if undated)", "int"),
    ("bucket", "Lifecycle risk bucket (already_eol, eol_90d, eol_180d, supported)", "text"),
    ("priority", "Lifecycle priority (P0-EoL, P1-90d, P2-180d, P3-Supported)", "text"),
    ("severity", "Derived severity (critical, high, medium, info)", "text"),
    ("poam_promoted", "Whether promoted into poam_items via ConMon SLA", "bool"),
    ("poam_id", "Linked poam_items.id if promoted", "int"),
)
KEEP_EOL_RADAR = tuple(c[0] for c in COLS_EOL_RADAR)


def migrate() -> None:
    for tbl in _ORG_TABLES:
        if tbl not in ten.ORG_TABLES:
            ten.ORG_TABLES.append(tbl)
    with _db.conn() as c:
        c.executescript(SCHEMA)


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _safe_query(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...]) -> list[Any]:
    try:
        return list(conn.execute(sql, params).fetchall())
    except sqlite3.OperationalError:
        return []


def _row_get(row: Any, key: str, idx: int, default: Any = "") -> Any:
    if isinstance(row, sqlite3.Row):
        try:
            v = row[key]
            return default if v is None else v
        except (IndexError, KeyError):
            return default
    try:
        v = row[idx]
        return default if v is None else v
    except (IndexError, KeyError, TypeError):
        return default


def _parse_date(raw: Any) -> Optional[date]:
    s = str(raw or "").strip()
    if not s or not ISO_DATE_RE.match(s):
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _norm_criticality(raw: Any, asset_type: Any = "") -> str:
    val = str(raw or "").strip().lower()
    if val in ("critical", "crit", "tier0", "tier-0", "tier 0", "mission-critical", "1"):
        return "critical"
    if val in ("high", "tier1", "tier-1", "tier 1", "important", "2"):
        return "high"
    if val in ("low", "tier3", "tier-3", "tier 3", "4"):
        return "low"
    if val in ("medium", "med", "moderate", "tier2", "tier-2", "tier 2", "3"):
        return "medium"
    t = str(asset_type or "").strip().lower()
    if t in ("firewall", "router", "domain controller", "dc", "pki", "hsm", "hypervisor"):
        return "high"
    return "medium"


def _norm_category(raw: Any, product: str) -> str:
    val = str(raw or "").strip().lower()
    if val in VALID_CATEGORIES:
        return val
    return _CATEGORY_MAP.get(product, "other")


def _norm_eol_field(raw: Any) -> str:
    if isinstance(raw, bool):
        return "true" if raw else "false"
    s = str(raw or "").strip()
    if not s:
        return "false"
    low = s.lower()
    if low in ("true", "yes", "eol"):
        return "true"
    if low in ("false", "no", "none", "null"):
        return "false"
    dt = _parse_date(s)
    if dt is not None:
        return dt.isoformat()
    return "false"


def _norm_support_field(raw: Any) -> str:
    if isinstance(raw, bool) or raw is None:
        return ""
    dt = _parse_date(raw)
    return dt.isoformat() if dt is not None else ""


def _record_eol_audit(conn: sqlite3.Connection, org_id: int, actor: str, action: str, ts_iso: str) -> None:
    try:
        conn.execute(
            "INSERT INTO audit(ts, who, action, org_id) VALUES(?,?,?,?)",
            (ts_iso, str(actor or "system"), action[:300], int(org_id)),
        )
    except sqlite3.OperationalError:
        try:
            conn.execute(
                "INSERT INTO audit(ts, who, action) VALUES(?,?,?)",
                (ts_iso, str(actor or "system"), action[:300]),
            )
        except sqlite3.OperationalError:
            pass


# ------------------------------------------------------------------ SSRF-Safe Live Feed Policy

def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_eol_feed_base_url(url: str) -> str:
    """Strictly allowlist HTTPS endoflife.date API base URL; reject private/IP/untrusted hosts."""
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("EoL feed base URL cannot be empty")
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError("EoL feed base URL must use HTTPS")
    if parsed.username or parsed.password:
        raise ValueError("EoL feed base URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("EoL feed base URL must not contain query parameters or fragments")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("EoL feed base URL missing hostname")
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_obj) or True:
            raise ValueError("EoL feed base URL cannot target an IP address")
    except ValueError as exc:
        if "cannot target an IP address" in str(exc):
            raise
    if host not in ALLOWED_EOL_HOSTS:
        raise ValueError(f"EoL feed host '{host}' is not in the allowlist ({', '.join(sorted(ALLOWED_EOL_HOSTS))})")
    path = parsed.path or ""
    if path != "/api" and not path.startswith("/api/"):
        raise ValueError("EoL feed base URL path must be '/api'")
    return f"https://{host}{path}"


def validate_products_csv(products_csv: str) -> list[str]:
    """Validate comma-separated product slugs against strict slug regex."""
    raw = str(products_csv or "").strip()
    if not raw:
        raise ValueError("At least one product slug is required")
    slugs: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        slug = part.strip().lower()
        if not slug:
            continue
        if not PRODUCT_SLUG_RE.match(slug):
            raise ValueError(f"Invalid product slug '{slug}'")
        if slug not in seen:
            seen.add(slug)
            slugs.append(slug)
    if not slugs:
        raise ValueError("At least one valid product slug is required")
    if len(slugs) > 40:
        raise ValueError("At most 40 product slugs may be configured for live sync")
    return slugs


def _verify_public_dns(hostname: str) -> None:
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS lookup failed for {hostname}: {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS addresses resolved for {hostname}")
    for info in infos:
        addr = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _is_forbidden_ip(ip_obj):
            raise ValueError(f"Refusing SSRF target: {hostname} resolved to non-public address {addr}")


def get_eol_feed_config(conn: sqlite3.Connection, org_id: int) -> dict[str, Any]:
    _ensure_schema(conn)
    oid = int(org_id)
    row = conn.execute(
        "SELECT live_feed_enabled, products_csv, feed_base_url, updated_by, updated_at "
        "FROM eol_feed_config WHERE org_id=?",
        (oid,),
    ).fetchone()
    if not row:
        return {
            "org_id": oid,
            "live_feed_enabled": False,
            "products_csv": DEFAULT_EOL_PRODUCTS_CSV,
            "feed_base_url": DEFAULT_EOL_FEED_BASE_URL,
            "updated_by": "",
            "updated_at": "",
        }
    return {
        "org_id": oid,
        "live_feed_enabled": bool(int(_row_get(row, "live_feed_enabled", 0, 0))),
        "products_csv": str(_row_get(row, "products_csv", 1, DEFAULT_EOL_PRODUCTS_CSV) or DEFAULT_EOL_PRODUCTS_CSV),
        "feed_base_url": str(_row_get(row, "feed_base_url", 2, DEFAULT_EOL_FEED_BASE_URL) or DEFAULT_EOL_FEED_BASE_URL),
        "updated_by": str(_row_get(row, "updated_by", 3, "") or ""),
        "updated_at": str(_row_get(row, "updated_at", 4, "") or ""),
    }


def save_eol_feed_config(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    live_feed_enabled: bool,
    products_csv: str,
    feed_base_url: str,
    actor: str,
) -> dict[str, Any]:
    _ensure_schema(conn)
    oid = int(org_id)
    valid_url = validate_eol_feed_base_url(feed_base_url)
    slugs = validate_products_csv(products_csv)
    clean_csv = ",".join(slugs)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        "INSERT INTO eol_feed_config(org_id, live_feed_enabled, products_csv, feed_base_url, updated_by, updated_at) "
        "VALUES(?,?,?,?,?,?) "
        "ON CONFLICT(org_id) DO UPDATE SET "
        "live_feed_enabled=excluded.live_feed_enabled, products_csv=excluded.products_csv, "
        "feed_base_url=excluded.feed_base_url, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (oid, 1 if live_feed_enabled else 0, clean_csv, valid_url, str(actor or ""), ts),
    )
    _record_eol_audit(
        conn,
        oid,
        actor,
        f"Updated EoL feed config (live_feed_enabled={int(bool(live_feed_enabled))}, products={len(slugs)})",
        ts,
    )
    return get_eol_feed_config(conn, oid)


# ------------------------------------------------------------------ Offline-First EoL Catalog Importer

def _extract_catalog_records(payload: Any, default_product: str = "") -> list[dict[str, Any]]:
    """Normalize multi-product or single-product endoflife.date JSON into a flat record list."""
    records: list[dict[str, Any]] = []
    prod_hint = str(default_product or "").strip().lower()
    if prod_hint and not PRODUCT_SLUG_RE.match(prod_hint):
        raise ValueError(f"Invalid product slug '{prod_hint}'")

    if isinstance(payload, dict):
        if isinstance(payload.get("products"), dict):
            for prod_key, cycles in payload["products"].items():
                slug = str(prod_key or "").strip().lower()
                if not PRODUCT_SLUG_RE.match(slug):
                    raise ValueError(f"Invalid product slug '{slug}' in catalog")
                if not isinstance(cycles, list):
                    raise ValueError(f"Product '{slug}' cycles must be a JSON list")
                for item in cycles:
                    if isinstance(item, dict):
                        rec = dict(item)
                        rec["product"] = slug
                        records.append(rec)
        elif isinstance(payload.get("entries"), list):
            for item in payload["entries"]:
                if isinstance(item, dict):
                    rec = dict(item)
                    if not rec.get("product") and prod_hint:
                        rec["product"] = prod_hint
                    records.append(rec)
        elif isinstance(payload.get("cycles"), list):
            slug = str(payload.get("product") or prod_hint).strip().lower()
            if not slug or not PRODUCT_SLUG_RE.match(slug):
                raise ValueError("Single-product catalog object requires a valid 'product' slug")
            for item in payload["cycles"]:
                if isinstance(item, dict):
                    rec = dict(item)
                    rec["product"] = slug
                    records.append(rec)
        else:
            raise ValueError(
                "EoL catalog JSON object must contain 'products' (mapping), 'entries' (list), or 'cycles' (list)"
            )
    elif isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            rec = dict(item)
            if not rec.get("product") and prod_hint:
                rec["product"] = prod_hint
            records.append(rec)
    else:
        raise ValueError("EoL catalog JSON must be an object or array")

    return records


def import_eol_catalog_bytes(
    conn: sqlite3.Connection,
    raw: bytes,
    *,
    org_id: int,
    actor: str,
    source: str = "manual_upload",
    default_product: str = "",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Validate, SHA-256 hash, and idempotently upsert EoL catalog JSON bytes."""
    _ensure_schema(conn)
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("EoL catalog payload must be bytes")
    if len(raw) > MAX_EOL_UPLOAD_BYTES:
        raise HTTPException(413, f"EoL catalog upload exceeds {MAX_EOL_UPLOAD_BYTES} bytes")
    if not raw.strip():
        raise ValueError("EoL catalog payload is empty")

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid EoL catalog JSON: {exc}") from exc

    records = _extract_catalog_records(payload, default_product=default_product)
    if not records:
        raise ValueError("EoL catalog JSON contained no valid entries")

    sha256_hex = hashlib.sha256(raw).hexdigest()
    ts_iso = (as_of or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    src = "endoflife_date" if source == "endoflife_date" else "manual_upload"

    upserted = 0
    skipped_invalid = 0
    products_seen: set[str] = set()

    for rec in records:
        product = str(rec.get("product") or "").strip().lower()
        cycle = str(rec.get("cycle") or "").strip()
        if not product or not PRODUCT_SLUG_RE.match(product):
            skipped_invalid += 1
            continue
        if not cycle or not CYCLE_RE.match(cycle):
            skipped_invalid += 1
            continue

        display_name = str(rec.get("display_name") or rec.get("displayName") or product).strip()[:120]
        category = _norm_category(rec.get("category"), product)
        release_dt = _parse_date(rec.get("release_date") or rec.get("releaseDate"))
        release_date = release_dt.isoformat() if release_dt else ""
        eol_raw = rec.get("eol_date") if "eol_date" in rec else rec.get("eol")
        eol_date = _norm_eol_field(eol_raw)
        support_date = _norm_support_field(rec.get("support_date") or rec.get("support"))
        lts_val = rec.get("lts")
        lts = 1 if (lts_val is True or (isinstance(lts_val, str) and bool(lts_val.strip()) and lts_val.strip().lower() not in ("false", "0", "no"))) else 0
        latest_version = str(rec.get("latest_version") or rec.get("latest") or "").strip()[:80]

        conn.execute(
            "INSERT INTO eol_catalog_entries("
            "product, cycle, display_name, category, release_date, eol_date, support_date, "
            "lts, latest_version, source, imported_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(product, cycle) DO UPDATE SET "
            "display_name=excluded.display_name, category=excluded.category, "
            "release_date=excluded.release_date, eol_date=excluded.eol_date, "
            "support_date=excluded.support_date, lts=excluded.lts, "
            "latest_version=excluded.latest_version, source=excluded.source, "
            "imported_at=excluded.imported_at",
            (
                product,
                cycle,
                display_name,
                category,
                release_date,
                eol_date,
                support_date,
                lts,
                latest_version,
                src,
                ts_iso,
            ),
        )
        products_seen.add(product)
        upserted += 1

    if upserted == 0:
        raise ValueError("No valid EoL entries found (each entry requires a valid 'product' slug and 'cycle')")

    conn.execute(
        "INSERT INTO eol_import_runs(org_id, source, product_count, entry_count, sha256, actor, created_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (int(org_id), src, len(products_seen), upserted, sha256_hex, str(actor or ""), ts_iso),
    )
    _record_eol_audit(
        conn,
        int(org_id),
        actor,
        f"Imported EoL catalog ({len(products_seen)} products, {upserted} cycles, source={src}, sha256={sha256_hex[:12]})",
        ts_iso,
    )
    return {
        "source": src,
        "product_count": len(products_seen),
        "entry_count": upserted,
        "skipped_invalid": skipped_invalid,
        "sha256": sha256_hex,
        "imported_at": ts_iso,
    }


def sync_eol_live_feed(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Opt-in SSRF-safe live sync from endoflife.date API (strictly disabled by default)."""
    cfg = get_eol_feed_config(conn, org_id)
    if not cfg["live_feed_enabled"]:
        raise HTTPException(400, "Live endoflife.date feed is disabled for this organization")
    base_url = validate_eol_feed_base_url(cfg["feed_base_url"])
    slugs = validate_products_csv(cfg["products_csv"])
    host = (urlparse(base_url).hostname or "").strip().lower()
    _verify_public_dns(host)

    combined: dict[str, list[dict[str, Any]]] = {}
    total_bytes = 0
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        for slug in slugs:
            target_url = f"{base_url}/{slug}.json"
            chunks: list[bytes] = []
            with client.stream("GET", target_url, headers={"Accept": "application/json"}) as resp:
                if resp.status_code != 200:
                    raise HTTPException(502, f"Upstream endoflife.date returned HTTP {resp.status_code} for '{slug}'")
                for part in resp.iter_bytes():
                    if not part:
                        continue
                    total_bytes += len(part)
                    if total_bytes > MAX_EOL_UPLOAD_BYTES:
                        raise HTTPException(413, f"EoL live feed response exceeds {MAX_EOL_UPLOAD_BYTES} bytes")
                    chunks.append(part)
            try:
                parsed = json.loads(b"".join(chunks).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPException(502, f"Invalid JSON from endoflife.date for '{slug}'") from exc
            if not isinstance(parsed, list):
                raise HTTPException(502, f"Unexpected non-list payload from endoflife.date for '{slug}'")
            combined[slug] = [item for item in parsed if isinstance(item, dict)]

    raw_bundle = json.dumps({"products": combined}, sort_keys=True).encode("utf-8")
    return import_eol_catalog_bytes(
        conn,
        raw_bundle,
        org_id=org_id,
        actor=actor,
        source="endoflife_date",
    )


# ------------------------------------------------------------------ Deterministic Normalization & Correlation

def _candidate_cycles(version_str: str) -> list[str]:
    """Generate deterministic cycle lookup keys from a detected version string (most specific first)."""
    raw = str(version_str or "").strip()
    if not raw:
        return []
    out: list[str] = []

    def _add(val: str) -> None:
        v = val.strip().lower()
        if v and v not in out:
            out.append(v)

    # Normalize spaces like "2012 R2" -> "2012-r2"
    r2_match = re.search(r"\b(20\d{2})\s*[-_ ]?\s*(r2)\b", raw, re.IGNORECASE)
    if r2_match:
        _add(f"{r2_match.group(1)}-{r2_match.group(2).lower()}")

    m = VER_TOKEN_RE.search(raw)
    if m:
        tok = re.sub(r"\s+", "-", m.group(1).strip().lower())
        _add(tok)
        # Strip trailing letters/suffixes on dotted numeric segments (e.g., 1.1.1w -> 1.1.1, 21.4r3 -> 21.4)
        num_match = re.match(r"^(\d+(?:\.\d+){0,3})", tok)
        if num_match:
            parts = num_match.group(1).split(".")
            if len(parts) >= 3:
                _add(".".join(parts[:3]))
            if len(parts) >= 2:
                _add(".".join(parts[:2]))
            if len(parts) >= 1:
                _add(parts[0])
    else:
        _add(re.sub(r"\s+", "-", raw.lower()))

    return out


def _detect_product_and_version(
    text: str,
    catalog_products: set[str],
    explicit_version: str = "",
) -> tuple[str, str]:
    """Deterministically extract (product_slug, detected_version) from an OS/firmware/component string."""
    norm = " ".join(str(text or "").strip().lower().split())
    if not norm:
        return "", ""

    matched_product = ""
    ver_after_match = ""

    # 1. Check curated aliases (longest first)
    for alias, slug in _PRODUCT_ALIASES:
        if slug not in catalog_products:
            continue
        idx = norm.find(alias)
        if idx >= 0:
            # Ensure word-ish boundaries so 'go' doesn't match 'google' or 'node' inside 'inode'
            before_ok = idx == 0 or not norm[idx - 1].isalnum()
            end = idx + len(alias)
            after_ok = end == len(norm) or not norm[end].isalnum()
            if before_ok and after_ok:
                matched_product = slug
                ver_after_match = norm[end:].strip(" :/-_")
                break

    # 2. Check any custom catalog product slugs directly (longest first)
    if not matched_product:
        for slug in sorted(catalog_products, key=lambda s: (-len(s), s)):
            variants = (slug, slug.replace("-", " "))
            for var in variants:
                idx = norm.find(var)
                if idx >= 0:
                    before_ok = idx == 0 or not norm[idx - 1].isalnum()
                    end = idx + len(var)
                    after_ok = end == len(norm) or not norm[end].isalnum()
                    if before_ok and after_ok:
                        matched_product = slug
                        ver_after_match = norm[end:].strip(" :/-_")
                        break
            if matched_product:
                break

    if not matched_product:
        return "", ""

    if explicit_version.strip():
        return matched_product, explicit_version.strip()

    # Extract version token preferring text immediately after the product name
    for candidate_src in (ver_after_match, norm):
        r2_match = re.search(r"\b(20\d{2}\s*[-_ ]?\s*r2)\b", candidate_src, re.IGNORECASE)
        if r2_match:
            return matched_product, re.sub(r"\s+", " ", r2_match.group(1).upper())
        m = VER_TOKEN_RE.search(candidate_src)
        if m:
            return matched_product, m.group(1).strip()

    return matched_product, ""


def _match_catalog_entry(
    product: str,
    version_str: str,
    catalog_by_product: dict[str, dict[str, dict[str, Any]]],
) -> Optional[dict[str, Any]]:
    cycles = catalog_by_product.get(product)
    if not cycles:
        return None
    for cand in _candidate_cycles(version_str):
        if cand in cycles:
            return cycles[cand]
    return None


def _classify_eol(
    eol_date_str: str,
    asset_criticality: str,
    as_of_date: date,
) -> tuple[str, str, str, Optional[int]]:
    """Classify an EoL date into (bucket, priority, severity, days_until_eol)."""
    s = str(eol_date_str or "").strip().lower()
    if s == "true":
        sev = "critical" if asset_criticality in ("critical", "high") else "high"
        return "already_eol", "P0-EoL", sev, None
    if s in ("", "false"):
        return "supported", "P3-Supported", "info", None

    eol_dt = _parse_date(s)
    if eol_dt is None:
        return "supported", "P3-Supported", "info", None

    days_left = (eol_dt - as_of_date).days
    if days_left < 0:
        sev = "critical" if asset_criticality in ("critical", "high") else "high"
        return "already_eol", "P0-EoL", sev, days_left
    if days_left <= 90:
        return "eol_90d", "P1-90d", "high", days_left
    if days_left <= 180:
        return "eol_180d", "P2-180d", "medium", days_left
    return "supported", "P3-Supported", "info", days_left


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
        if sk and pid > 0:
            out[sk] = pid
    return out


def build_eol_radar(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q_text: str = "",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Correlate org-scoped assets and SBOM components against eol_catalog_entries."""
    _ensure_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.date()

    org_rows = _safe_query(conn, "SELECT name FROM orgs WHERE id=?", (oid,))
    org_name = str(_row_get(org_rows[0], "name", 0, f"Org #{oid}")) if org_rows else f"Org #{oid}"

    # Load catalog entries
    cat_rows = _safe_query(
        conn,
        "SELECT product, cycle, display_name, category, release_date, eol_date, support_date, "
        "lts, latest_version, source, imported_at FROM eol_catalog_entries",
        (),
    )
    catalog_by_product: dict[str, dict[str, dict[str, Any]]] = {}
    total_catalog_entries = 0
    latest_import = ""
    for r in cat_rows:
        prod = str(_row_get(r, "product", 0, "")).strip().lower()
        cyc = str(_row_get(r, "cycle", 1, "")).strip()
        if not prod or not cyc:
            continue
        imp = str(_row_get(r, "imported_at", 10, "") or "")
        if imp > latest_import:
            latest_import = imp
        entry = {
            "product": prod,
            "cycle": cyc,
            "display_name": str(_row_get(r, "display_name", 2, prod) or prod),
            "category": str(_row_get(r, "category", 3, "other") or "other"),
            "release_date": str(_row_get(r, "release_date", 4, "") or ""),
            "eol_date": str(_row_get(r, "eol_date", 5, "") or ""),
            "support_date": str(_row_get(r, "support_date", 6, "") or ""),
            "lts": bool(int(_row_get(r, "lts", 7, 0) or 0)),
            "latest_version": str(_row_get(r, "latest_version", 8, "") or ""),
            "source": str(_row_get(r, "source", 9, "manual_upload") or "manual_upload"),
            "imported_at": imp,
        }
        catalog_by_product.setdefault(prod, {})[cyc.lower()] = entry
        total_catalog_entries += 1

    catalog_products = set(catalog_by_product.keys())
    poam_links = _load_active_poam_links(conn, oid)
    all_items: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    # 1. Correlate org-scoped assets (OS / firmware / vendor + model + os_version)
    asset_rows = _safe_query(
        conn,
        "SELECT id, name, type, vendor, model, os_version, criticality "
        "FROM assets WHERE org_id = ?",
        (oid,),
    )
    if not asset_rows:
        # Fallback if criticality column not yet migrated
        fallback_rows = _safe_query(
            conn,
            "SELECT id, name, type, vendor, model, os_version FROM assets WHERE org_id = ?",
            (oid,),
        )
        asset_rows = [tuple(r) + ("",) for r in fallback_rows]

    for r in asset_rows:
        aid = int(_row_get(r, "id", 0, 0) or 0)
        aname = str(_row_get(r, "name", 1, f"Asset #{aid}") or f"Asset #{aid}")
        atype = str(_row_get(r, "type", 2, "") or "")
        vendor = str(_row_get(r, "vendor", 3, "") or "")
        model = str(_row_get(r, "model", 4, "") or "")
        os_ver = str(_row_get(r, "os_version", 5, "") or "")
        raw_crit = _row_get(r, "criticality", 6, "")
        crit = _norm_criticality(raw_crit, atype)

        if not catalog_products:
            continue

        # Try os_version first, then combined vendor + model + os_version
        prod, det_ver = _detect_product_and_version(os_ver, catalog_products)
        if not prod or not det_ver:
            combined = " ".join(p for p in (vendor, model, os_ver) if p).strip()
            prod, det_ver = _detect_product_and_version(combined, catalog_products)
        if not prod or not det_ver:
            continue

        entry = _match_catalog_entry(prod, det_ver, catalog_by_product)
        if not entry:
            continue

        bkt, prio, sev, days_left = _classify_eol(entry["eol_date"], crit, as_of_date)
        skey = f"eol:asset:{aid}:{entry['product']}:{entry['cycle']}"[:140]
        if skey in seen_keys:
            continue
        seen_keys.add(skey)
        poam_id = poam_links.get(skey)
        all_items.append({
            "source_key": skey,
            "org_id": oid,
            "source_type": "asset",
            "source_id": str(aid),
            "asset_id": aid,
            "asset_name": aname,
            "asset_criticality": crit,
            "component_name": os_ver or f"{vendor} {model}".strip() or entry["display_name"],
            "detected_version": det_ver,
            "product": entry["product"],
            "display_name": entry["display_name"],
            "category": entry["category"],
            "cycle": entry["cycle"],
            "eol_date": entry["eol_date"],
            "support_date": entry["support_date"],
            "latest_version": entry["latest_version"],
            "lts": entry["lts"],
            "days_until_eol": days_left,
            "bucket": bkt,
            "priority": prio,
            "severity": sev,
            "poam_promoted": bool(poam_id),
            "poam_id": poam_id,
        })

    # 2. Correlate org-scoped SBOM components (sbom_comps + sbom_docs)
    sbom_rows = _safe_query(
        conn,
        "SELECT d.id, d.product, d.version, c.name, c.version AS comp_version, vo.criticality "
        "FROM sbom_comps c "
        "JOIN sbom_docs d ON d.id = c.doc_id "
        "LEFT JOIN vrisk_org vo ON vo.org_id = d.org_id AND vo.vendor_id = d.vendor_id "
        "WHERE d.org_id = ?",
        (oid,),
    )
    if not sbom_rows:
        sbom_fallback = _safe_query(
            conn,
            "SELECT d.id, d.product, d.version, c.name, c.version AS comp_version "
            "FROM sbom_comps c "
            "JOIN sbom_docs d ON d.id = c.doc_id "
            "WHERE d.org_id = ?",
            (oid,),
        )
        sbom_rows = [tuple(r) + ("",) for r in sbom_fallback]

    for r in sbom_rows:
        if not catalog_products:
            break
        doc_id = int(_row_get(r, "id", 0, 0) or 0)
        doc_prod = str(_row_get(r, "product", 1, f"SBOM #{doc_id}") or f"SBOM #{doc_id}")
        comp_name = str(_row_get(r, "name", 3, "") or "")
        comp_ver = str(_row_get(r, "comp_version", 4, "") or "")
        vcrit = _row_get(r, "criticality", 5, "")
        crit = _norm_criticality(vcrit)

        prod, det_ver = _detect_product_and_version(comp_name, catalog_products, explicit_version=comp_ver)
        if not prod or not det_ver:
            continue

        entry = _match_catalog_entry(prod, det_ver, catalog_by_product)
        if not entry:
            continue

        bkt, prio, sev, days_left = _classify_eol(entry["eol_date"], crit, as_of_date)
        skey = f"eol:sbom:{doc_id}:{comp_name}:{entry['product']}:{entry['cycle']}"[:140]
        if skey in seen_keys:
            continue
        seen_keys.add(skey)
        poam_id = poam_links.get(skey)
        all_items.append({
            "source_key": skey,
            "org_id": oid,
            "source_type": "sbom",
            "source_id": f"{doc_id}:{comp_name}",
            "asset_id": None,
            "asset_name": doc_prod,
            "asset_criticality": crit,
            "component_name": comp_name,
            "detected_version": det_ver,
            "product": entry["product"],
            "display_name": entry["display_name"],
            "category": entry["category"],
            "cycle": entry["cycle"],
            "eol_date": entry["eol_date"],
            "support_date": entry["support_date"],
            "latest_version": entry["latest_version"],
            "lts": entry["lts"],
            "days_until_eol": days_left,
            "bucket": bkt,
            "priority": prio,
            "severity": sev,
            "poam_promoted": bool(poam_id),
            "poam_id": poam_id,
        })

    # Deterministic sort: bucket severity, days_until_eol asc, asset criticality, product, source_key
    all_items.sort(
        key=lambda x: (
            _BUCKET_RANK.get(x["bucket"], 99),
            x["days_until_eol"] if x["days_until_eol"] is not None else (-999999 if x["bucket"] == "already_eol" else 999999),
            _CRIT_RANK.get(x["asset_criticality"], 9),
            x["product"],
            x["source_key"],
        )
    )

    # Apply filters
    b_flt = (bucket or "").strip().lower()
    st_flt = (source_type or "").strip().lower()
    p_flt = (product or "").strip().lower()
    q_flt = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for item in all_items:
        if b_flt == "at_risk":
            if item["bucket"] == "supported":
                continue
        elif b_flt and item["bucket"] != b_flt:
            continue
        if st_flt and item["source_type"] != st_flt:
            continue
        if p_flt and item["product"] != p_flt:
            continue
        if q_flt:
            hay = " ".join(
                str(item.get(k) or "")
                for k in ("asset_name", "component_name", "detected_version", "product", "display_name", "cycle", "category")
            ).lower()
            if q_flt not in hay:
                continue
        filtered.append(item)

    by_bucket = {b: 0 for b in VALID_BUCKETS}
    promoted_count = 0
    for item in all_items:
        by_bucket[item["bucket"]] = by_bucket.get(item["bucket"], 0) + 1
        if item["poam_promoted"]:
            promoted_count += 1

    at_risk_count = by_bucket["already_eol"] + by_bucket["eol_90d"] + by_bucket["eol_180d"]
    unpromoted_at_risk = sum(
        1 for item in all_items if item["bucket"] in ("already_eol", "eol_90d") and not item["poam_promoted"]
    )

    run_rows = _safe_query(
        conn,
        "SELECT id, source, product_count, entry_count, sha256, actor, created_at "
        "FROM eol_import_runs WHERE org_id=? ORDER BY id DESC LIMIT 10",
        (oid,),
    )
    import_runs = [
        {
            "id": int(_row_get(r, "id", 0, 0)),
            "source": str(_row_get(r, "source", 1, "")),
            "product_count": int(_row_get(r, "product_count", 2, 0)),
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
        "catalog_products": len(catalog_products),
        "catalog_entries": total_catalog_entries,
        "catalog_imported_at": latest_import,
        "total_matched": len(all_items),
        "filtered_matched": len(filtered),
        "already_eol_count": by_bucket["already_eol"],
        "eol_90d_count": by_bucket["eol_90d"],
        "eol_180d_count": by_bucket["eol_180d"],
        "supported_count": by_bucket["supported"],
        "at_risk_count": at_risk_count,
        "promoted_count": promoted_count,
        "unpromoted_high_risk_count": unpromoted_at_risk,
        "by_bucket": by_bucket,
    }
    return {
        "summary": summary,
        "items": filtered,
        "all_items": all_items,
        "import_runs": import_runs,
        "catalog_product_list": sorted(catalog_products),
    }


def load_org_eol_radar(
    org_id: int,
    *,
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q_text: str = "",
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    with _db.conn() as c:
        return build_eol_radar(
            c,
            org_id,
            bucket=bucket,
            source_type=source_type,
            product=product,
            q_text=q_text,
            as_of=as_of,
        )


# ------------------------------------------------------------------ 1-Click POA&M Promotion via ConMon SLA Engine

def promote_eol_findings_to_poam(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    actor: str,
    source_keys: Optional[list[str]] = None,
    as_of: Optional[datetime] = None,
) -> dict[str, Any]:
    """Idempotently promote at-risk EoL findings into poam_items via ConMon SLA policy."""
    _ensure_schema(conn)
    conmon._ensure_action_loop_schema(conn)
    oid = int(org_id)
    now_dt = as_of or datetime.now(timezone.utc)
    as_of_date = now_dt.strftime("%Y-%m-%d")
    as_of_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    policy = conmon.get_conmon_sla_policy(conn, oid)
    data = build_eol_radar(conn, oid, as_of=now_dt)
    candidates = data["all_items"]

    if source_keys is not None:
        wanted = {str(k).strip() for k in source_keys if str(k).strip()}
        candidates = [c for c in candidates if c["source_key"] in wanted and c["bucket"] != "supported"]
    else:
        candidates = [c for c in candidates if c["bucket"] in ("already_eol", "eol_90d")]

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

        sev = cand["severity"] if cand["severity"] in ("critical", "high", "medium") else "high"
        sla_days = conmon._sla_days_for_severity(policy, sev)
        sla_due_date = (now_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")
        if cand["bucket"] == "already_eol":
            effective_due_date = sla_due_date
        else:
            eol_dt = _parse_date(cand["eol_date"])
            effective_due_date = min(eol_dt.isoformat(), sla_due_date) if eol_dt is not None else sla_due_date

        if plan_id is None:
            plan_id = conmon._ensure_org_poam_plan(conn, oid, actor, as_of_date, as_of_iso)
            cnt_rows = _safe_query(conn, "SELECT COUNT(*) AS c FROM poam_items WHERE plan_id=?", (plan_id,))
            next_seq = int(_row_get(cnt_rows[0], "c", 0, 0)) if cnt_rows else 0

        next_seq += 1
        item_key = f"POAM-{plan_id}-{next_seq:04d}"
        title = (
            f"Unsupported/Expiring {cand['display_name']} {cand['cycle']} ({cand['priority']}) "
            f"on {cand['asset_name']}"
        )[:240]
        detail = (
            f"EoL Lifecycle Risk | Product: {cand['product']} {cand['cycle']} | "
            f"Detected: {cand['detected_version']} | EoL: {cand['eol_date'] or 'unknown'} | "
            f"Bucket: {cand['bucket']} | Asset Criticality: {cand['asset_criticality']} | "
            f"Action: Upgrade or migrate to a vendor-supported release per NIST SA-22"
        )[:600]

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
                "SA-22 / CM-8",
                str(actor or "system"),
                "Systems & Lifecycle Engineering",
                effective_due_date,
                f"Promoted from EoL Radar {skey} (EoL={cand['eol_date'] or 'n/a'}, ConMon SLA={sla_days}d)",
                "EoL Lifecycle Risk Radar",
                conmon._poam_risk_label(sev),
                "Ongoing",
                detail,
                cand["asset_id"],
                None,
                as_of_iso,
                as_of_iso,
                str(actor or "system"),
            ),
        )
        poam_item_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO conmon_poam_links("
            "org_id, source_key, source_table, source_id, poam_id, severity, title, status, promoted_by, promoted_at"
            ") VALUES(?,?,?,?,?,?,?,'active',?,?)",
            (
                oid,
                skey,
                cand["source_type"],
                str(cand["source_id"]),
                poam_item_id,
                sev,
                title,
                str(actor or "system"),
                as_of_iso,
            ),
        )
        existing_keys.add(skey)
        promoted_items.append({
            "source_key": skey,
            "product": cand["product"],
            "cycle": cand["cycle"],
            "bucket": cand["bucket"],
            "poam_item_id": poam_item_id,
            "item_key": item_key,
            "severity": sev,
            "sla_days": sla_days,
            "scheduled_completion": effective_due_date,
        })

    if promoted_items:
        _record_eol_audit(
            conn,
            oid,
            actor,
            f"Promoted {len(promoted_items)} EoL lifecycle finding(s) to POA&M via ConMon SLA",
            as_of_iso,
        )

    return {
        "org_id": oid,
        "promoted": len(promoted_items),
        "skipped_existing": skipped_existing,
        "items": promoted_items,
    }


# ------------------------------------------------------------------ Formula-Safe CSV & SHA-256 JSON Exports

def build_eol_radar_csv(
    org_id: int,
    *,
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q_text: str = "",
) -> str:
    data = load_org_eol_radar(
        org_id,
        bucket=bucket,
        source_type=source_type,
        product=product,
        q_text=q_text,
    )
    buf = io.StringIO()
    cols = [c[0] for c in COLS_EOL_RADAR]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for item in data["items"]:
        writer.writerow([_csv_safe(item.get(k, "")) for k in cols])
    return buf.getvalue()


def build_eol_radar_json(
    org_id: int,
    *,
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q_text: str = "",
) -> bytes:
    data = load_org_eol_radar(
        org_id,
        bucket=bucket,
        source_type=source_type,
        product=product,
        q_text=q_text,
    )
    body = {
        "schema": "mmit.assets.eol_radar.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": data["summary"],
        "items": data["items"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(body, indent=2, sort_keys=True).encode("utf-8")


# ------------------------------------------------------------------ UI Routes (/assets/eol-radar)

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


@router.get("/assets/eol-radar", response_class=HTMLResponse)
def ui_eol_radar(
    request: Request,
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q: str = "",
    msg: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    b_clean = bucket.strip().lower() if bucket.strip().lower() in VALID_BUCKET_FILTERS else ""
    st_clean = source_type.strip().lower() if source_type.strip().lower() in VALID_SOURCE_TYPES else ""
    p_clean = product.strip().lower() if PRODUCT_SLUG_RE.match(product.strip().lower()) else ""
    q_clean = q.strip()[:120]

    with _db.conn() as c:
        data = build_eol_radar(
            c,
            org_id,
            bucket=b_clean,
            source_type=st_clean,
            product=p_clean,
            q_text=q_clean,
        )
        feed_cfg = get_eol_feed_config(c, org_id)
        sla_policy = conmon.get_conmon_sla_policy(c, org_id)

    return render(
        request,
        "eol_radar.html",
        u,
        summary=data["summary"],
        items=data["items"],
        import_runs=data["import_runs"],
        catalog_products=data["catalog_product_list"],
        feed_cfg=feed_cfg,
        sla_policy=sla_policy,
        can_manage=_can_manage(u),
        filter_bucket=b_clean,
        filter_source_type=st_clean,
        filter_product=p_clean,
        filter_q=q_clean,
        msg=msg,
    )


@router.post("/assets/eol-radar/import")
async def ui_eol_import(
    file: UploadFile = File(...),
    product: str = Form(""),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    raw = await sec.read_upload_limited(file, max_bytes=MAX_EOL_UPLOAD_BYTES, allow_ext={".json"})
    try:
        with _db.conn() as c:
            res = import_eol_catalog_bytes(
                c,
                raw,
                org_id=org_id,
                actor=actor,
                source="manual_upload",
                default_product=product.strip().lower(),
            )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return go(
        "/assets/eol-radar",
        f"Imported EoL catalog ({res['product_count']} products, {res['entry_count']} cycles, SHA-256 {res['sha256'][:12]})",
    )


@router.post("/assets/eol-radar/feed-config")
def ui_eol_feed_config(
    live_feed_enabled: str = Form(""),
    products_csv: str = Form(DEFAULT_EOL_PRODUCTS_CSV),
    feed_base_url: str = Form(DEFAULT_EOL_FEED_BASE_URL),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    enabled = str(live_feed_enabled or "").strip().lower() in ("1", "true", "on", "yes")
    try:
        with _db.conn() as c:
            cfg = save_eol_feed_config(
                c,
                org_id,
                live_feed_enabled=enabled,
                products_csv=products_csv,
                feed_base_url=feed_base_url,
                actor=actor,
            )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    state = "enabled" if cfg["live_feed_enabled"] else "disabled"
    return go("/assets/eol-radar", f"EoL live feed {state}")


@router.post("/assets/eol-radar/sync")
def ui_eol_sync(u=Depends(user)):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    try:
        with _db.conn() as c:
            res = sync_eol_live_feed(c, org_id, actor=actor)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return go(
        "/assets/eol-radar",
        f"Synced live EoL catalog ({res['product_count']} products, {res['entry_count']} cycles)",
    )


@router.post("/assets/eol-radar/promote")
def ui_eol_promote(
    source_key: str = Form(""),
    u=Depends(user),
):
    org_id = _active_org(u, MANAGE_ROLES)
    actor = str(u.get("username") or "unknown")
    keys = [source_key.strip()] if source_key.strip() else None
    with _db.conn() as c:
        res = promote_eol_findings_to_poam(c, org_id, actor=actor, source_keys=keys)
    return go(
        "/assets/eol-radar",
        f"Promoted {res['promoted']} EoL finding(s) to POA&M ({res['skipped_existing']} already linked)",
    )


@router.get("/assets/eol-radar/export.csv")
def ui_eol_export_csv(
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    b_clean = bucket.strip().lower() if bucket.strip().lower() in VALID_BUCKET_FILTERS else ""
    st_clean = source_type.strip().lower() if source_type.strip().lower() in VALID_SOURCE_TYPES else ""
    p_clean = product.strip().lower() if PRODUCT_SLUG_RE.match(product.strip().lower()) else ""
    q_clean = q.strip()[:120]
    csv_text = build_eol_radar_csv(
        org_id,
        bucket=b_clean,
        source_type=st_clean,
        product=p_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported EoL lifecycle risk radar CSV (org {org_id})")
    return Response(
        csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-eol-radar-org{org_id}.csv"'},
    )


@router.get("/assets/eol-radar/export.json")
def ui_eol_export_json(
    bucket: str = "",
    source_type: str = "",
    product: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _active_org(u, READ_ROLES)
    b_clean = bucket.strip().lower() if bucket.strip().lower() in VALID_BUCKET_FILTERS else ""
    st_clean = source_type.strip().lower() if source_type.strip().lower() in VALID_SOURCE_TYPES else ""
    p_clean = product.strip().lower() if PRODUCT_SLUG_RE.match(product.strip().lower()) else ""
    q_clean = q.strip()[:120]
    data = build_eol_radar_json(
        org_id,
        bucket=b_clean,
        source_type=st_clean,
        product=p_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported EoL lifecycle risk radar JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-eol-radar-org{org_id}.json"'},
    )


# ------------------------------------------------------------------ Integrator REST API

@router.get("/api/v1/assets/eol-radar")
def api_assets_eol_radar(
    request: Request,
    bucket: Optional[str] = None,
    source_type: Optional[str] = None,
    product: Optional[str] = None,
    org_id: Optional[int] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "assets:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    b_clean = (bucket or "").strip().lower()
    if b_clean and b_clean not in VALID_BUCKET_FILTERS:
        raise ApiError(
            400,
            "invalid_parameter",
            "bucket must be 'already_eol', 'eol_90d', 'eol_180d', 'supported', or 'at_risk'",
        )
    st_clean = (source_type or "").strip().lower()
    if st_clean and st_clean not in VALID_SOURCE_TYPES:
        raise ApiError(400, "invalid_parameter", "source_type must be 'asset' or 'sbom'")
    p_clean = (product or "").strip().lower()
    if p_clean and not PRODUCT_SLUG_RE.match(p_clean):
        raise ApiError(400, "invalid_parameter", "product must be a valid slug")
    q_clean = (q or "").strip()[:120]

    res = load_org_eol_radar(
        target_org,
        bucket=b_clean,
        source_type=st_clean,
        product=p_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(request, tok, "eol_radar", res["items"], COLS_EOL_RADAR, KEEP_EOL_RADAR)
    payload = json.loads(resp.body)
    payload["summary"] = res["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


def audit_eol_lifecycle_risk(
    warn_window_days: int = 90,
    max_catalog_age_days: int = 90,
) -> dict:
    """NIST SP 800-53 SA-22 / CM-8 / SI-2, CIS Controls v8 & CISA Unsupported System Lifecycle Risk Auditor."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()
    warn_window_days = max(1, min(int(warn_window_days or 90), 365))
    max_catalog_age_days = max(1, min(int(max_catalog_age_days or 90), 730))

    try:
        entries = _db.q("SELECT product, cycle, display_name, eol_date FROM eol_catalog_entries")
    except Exception:
        entries = []

    try:
        latest_run = _db.q("SELECT id, created_at FROM eol_import_runs ORDER BY id DESC LIMIT 1", one=True)
    except Exception:
        latest_run = None

    try:
        feeds = _db.q("SELECT org_id, live_feed_enabled, feed_base_url FROM eol_feed_config")
    except Exception:
        feeds = []

    try:
        assets = _db.q("SELECT id, name, vendor, model, os_version FROM assets WHERE COALESCE(os_version, '') != ''")
    except Exception:
        assets = []

    findings: list[dict] = []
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

    for fc in feeds:
        if int(fc.get("live_feed_enabled") or 0):
            furl = str(fc.get("feed_base_url") or "").strip()
            parsed = urlparse(furl)
            if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() not in ALLOWED_EOL_HOSTS:
                _add(
                    "critical",
                    "NIST SC-7 / SA-22",
                    "EOL_FEED_INSECURE_URL",
                    f"eol_feed_config:org:{fc.get('org_id')}",
                    f"Live EoL feed URL '{furl}' violates HTTPS / allowlisted host policy.",
                    "Restrict live EoL feed URL to https://endoflife.date/api or switch to offline air-gapped JSON imports.",
                )

    if latest_run and latest_run.get("created_at"):
        try:
            ts = datetime.fromisoformat(str(latest_run["created_at"]).replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            age_d = (now_dt - ts).days
            if age_d > max_catalog_age_days:
                _add(
                    "medium",
                    "NIST SA-22 / CM-8",
                    "EOL_CATALOG_STALE",
                    f"eol_import_run:{latest_run.get('id')}",
                    f"Latest EoL catalog import is {age_d} days old (threshold {max_catalog_age_days}d).",
                    "Import a refreshed EoL catalog JSON snapshot to keep lifecycle classifications current.",
                )
        except Exception:
            pass

    expired_assets = 0
    approaching_assets = 0
    for a in assets:
        os_str = f"{a.get('vendor') or ''} {a.get('model') or ''} {a.get('os_version') or ''}".lower()
        aname = str(a.get("name") or f"asset-{a.get('id')}")
        for e in entries:
            prod = str(e.get("product") or "").lower()
            cyc = str(e.get("cycle") or "").lower()
            eol_s = str(e.get("eol_date") or "").strip()
            if not prod or not cyc or not eol_s:
                continue
            if prod in os_str and cyc in os_str:
                try:
                    eol_d = date.fromisoformat(eol_s[:10])
                except Exception:
                    continue
                delta = (eol_d - today).days
                if delta < 0:
                    expired_assets += 1
                    _add(
                        "critical",
                        "NIST SA-22 / SI-2",
                        "EOL_ASSET_UNSUPPORTED_SYSTEM",
                        f"asset:{a.get('id')}:{aname}",
                        f"Asset '{aname}' ({a.get('os_version')}) is past End-of-Life ({eol_d.isoformat()}, {-delta}d overdue).",
                        "Decommission, upgrade, or isolate the unsupported system and track remediation in POA&M.",
                    )
                elif delta <= warn_window_days:
                    approaching_assets += 1
                    _add(
                        "high",
                        "NIST SA-22 / CM-8",
                        "EOL_ASSET_APPROACHING_EOL",
                        f"asset:{a.get('id')}:{aname}",
                        f"Asset '{aname}' ({a.get('os_version')}) reaches End-of-Life in {delta} days ({eol_d.isoformat()}).",
                        "Schedule OS/firmware upgrade before the EoL cutoff date.",
                    )
                break

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 SA-22 / CM-8 / SI-2",
            "CIS Controls v8 Asset Lifecycle",
            "CISA Unsupported System Guidance",
        ],
        "thresholds": {
            "warn_window_days": warn_window_days,
            "max_catalog_age_days": max_catalog_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "catalog_entries": len(entries),
            "assets_checked": len(assets),
            "expired_assets": expired_assets,
            "approaching_eol_assets": approaching_assets,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _eol_lifecycle_risk_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# End-of-Life (EoL) & Unsupported System Lifecycle Risk Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Inventory:** catalog_entries={s['catalog_entries']}, assets_checked={s['assets_checked']}, expired={s['expired_assets']}, approaching_eol={s['approaching_eol_assets']}",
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
        lines.append("| clean | SA-22 / CM-8 | CLEAN | eol_radar | Zero End-of-Life asset, stale catalog, or insecure feed findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/eol-lifecycle-risk-audit")
def api_eol_lifecycle_risk_audit(
    request: Request,
    warn_window_days: int = 90,
    max_catalog_age_days: int = 90,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_eol_lifecycle_risk(
        warn_window_days=warn_window_days,
        max_catalog_age_days=max_catalog_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_eol_lifecycle_risk_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
