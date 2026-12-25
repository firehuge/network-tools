"""Automated Non-Destructive Backup Restore Verification (NIST SP 800-53 CP-9).

Restores a selected MMIT backup artifact into an isolated scratch directory,
runs deterministic integrity, table/row parity, and audit hash-chain checks
against the restored scratch database (never touching the live database),
cleans up the scratch directory unconditionally, records org-scoped run
history, and emits a SHA-256 CP-9 evidence artifact into the shared Evidence
Vault.
"""
from __future__ import annotations

import csv
import datetime as dt
import fnmatch
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import alerts, db, db_backend
from ..db import now
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, auditlog, evidence_auto, selfbackup, tenancy as ten
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS backup_restore_tests(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    backup_name TEXT NOT NULL,
    backup_sha256 TEXT NOT NULL DEFAULT '',
    backup_format TEXT NOT NULL DEFAULT 'unknown',
    status TEXT NOT NULL,
    integrity_ok INTEGER NOT NULL DEFAULT 0,
    integrity_detail TEXT NOT NULL DEFAULT '',
    table_count INTEGER NOT NULL DEFAULT 0,
    parity_status TEXT NOT NULL DEFAULT 'fail',
    parity_json TEXT NOT NULL DEFAULT '{}',
    audit_chain_status TEXT NOT NULL DEFAULT 'empty',
    audit_rows_checked INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    scratch_cleaned INTEGER NOT NULL DEFAULT 0,
    evidence_artifact_id INTEGER,
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_backup_restore_tests_org ON backup_restore_tests(org_id, id DESC);

CREATE TABLE IF NOT EXISTS backup_restore_schedules(
    org_id INTEGER PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    cadence TEXT NOT NULL DEFAULT 'disabled',
    backup_selector TEXT NOT NULL DEFAULT 'latest',
    alert_on_failure INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT NOT NULL DEFAULT '',
    next_run_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT '',
    last_run_id INTEGER,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
"""

READ_ROLES = frozenset({"ISSO", "Auditor", "Server"})
VALID_STATUSES = ("pass", "fail")
VALID_CADENCES = ("disabled", "weekly", "monthly")
_SAFE_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._*? -]{0,119}$")
CRITICAL_TABLES = ("users", "orgs", "settings")
CORE_PARITY_TABLES = (
    "users",
    "orgs",
    "settings",
    "audit",
    "assets",
    "evidence_vault_artifacts",
)
SUPPORTED_SUFFIXES = (
    ".mmitbk",
    ".tar.gz",
    ".tgz",
    ".db.gz",
    ".sqlite.gz",
    ".sqlite3.gz",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".gz",
)
MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB cap for gzip/archive extraction
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


# ---------------------------------------------------------------- API v1 columns

COLS_BACKUP_RESTORE_TESTS = [
    ("id", "Restore verification run ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("backup_name", "Backup artifact filename", "text"),
    ("backup_sha256", "SHA-256 digest of the backup artifact", "text"),
    ("backup_format", "Detected backup format (mmitbk2, mmitbk1, mmit-tar-gz, sqlite-gz, sqlite)", "text"),
    ("status", "Overall verification status (pass or fail)", "text"),
    ("integrity_ok", "1 if PRAGMA integrity_check returned ok, else 0", "int"),
    ("integrity_detail", "PRAGMA integrity_check output or failure reason", "text"),
    ("table_count", "Number of user tables restored in scratch DB", "int"),
    ("parity_status", "Table and row parity status (pass, warn, fail)", "text"),
    ("parity_json", "JSON details of table/row parity comparison", "text"),
    ("audit_chain_status", "Audit hash-chain status (pass, fail, empty)", "text"),
    ("audit_rows_checked", "Number of sealed audit rows verified", "int"),
    ("duration_ms", "Verification duration in milliseconds", "int"),
    ("scratch_cleaned", "1 if isolated scratch directory was removed cleanly", "int"),
    ("evidence_artifact_id", "Evidence Vault artifact ID for CP-9 report", "int"),
    ("evidence_sha256", "SHA-256 digest of the emitted CP-9 evidence report", "text"),
    ("actor", "User or system actor that initiated the verification", "text"),
    ("created_at", "UTC timestamp of the verification run", "text"),
]

KEEP_BACKUP_RESTORE_TESTS = tuple(c[0] for c in COLS_BACKUP_RESTORE_TESTS)


# ---------------------------------------------------------------- Helpers & Auth

def _formula_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


def _user_groups(u: dict[str, Any]) -> set[str]:
    raw = u.get("groups") or u.get("group_list") or ()
    if isinstance(raw, str):
        return {g.strip() for g in raw.split(",") if g.strip()}
    return {str(g).strip() for g in raw if str(g).strip()}


def _allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    if adm:
        return adm
    if _user_groups(u) & READ_ROLES:
        return {int(o) for o in (ten.view_orgs(u) or ())}
    return set()


def _active_org(u: dict[str, Any]) -> int:
    allowed = sorted(_allowed_orgs(u))
    if not allowed:
        raise HTTPException(status_code=403, detail="Insufficient permissions for backup restore verification")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _can_read(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    if ten.admin_orgs(u):
        return True
    return bool((_user_groups(u) & READ_ROLES) and _allowed_orgs(u))


def _can_write(u: dict[str, Any], org_id: int) -> bool:
    if u.get("is_platform_admin"):
        return True
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    return int(org_id) in adm


def _require_read(u: dict[str, Any]) -> int:
    if not _can_read(u):
        raise HTTPException(status_code=403, detail="Insufficient permissions for backup restore verification")
    return _active_org(u)


def _require_write(u: dict[str, Any]) -> int:
    org_id = _active_org(u)
    if not _can_write(u, org_id):
        raise HTTPException(status_code=403, detail="Platform or organization administrator required")
    return org_id


# ---------------------------------------------------------------- Path validation & discovery

def _resolve_backup_path(backup_name: str, backup_dir: Optional[str] = None) -> Path:
    """Strictly canonicalize a backup filename inside backup_dir.

    Rejects path traversal, path separators, null bytes, non-regular files,
    and symlinks resolving outside backup_dir.
    """
    name = (backup_name or "").strip()
    if not name or "\x00" in name or "/" in name or "\\" in name or ".." in name:
        raise ValueError("Invalid backup filename")
    if Path(name).name != name or not _SAFE_NAME_RE.match(name):
        raise ValueError("Invalid backup filename")

    base = Path(backup_dir if backup_dir is not None else selfbackup.bdir()).resolve()
    candidate = base / name
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        raise FileNotFoundError("Backup file not found") from None
    except OSError:
        raise ValueError("Invalid backup path") from None

    try:
        resolved.relative_to(base)
    except ValueError:
        raise ValueError("Backup path escapes backup directory") from None

    if not resolved.is_file():
        raise ValueError("Backup target is not a regular file")
    return resolved


def _detect_format_hint(path: Path) -> tuple[bool, str]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError:
        return False, "unknown"
    if head.startswith(selfbackup.MAGIC2):
        return True, "mmitbk2"
    if head.startswith(selfbackup.MAGIC):
        return True, "mmitbk1"
    if head.startswith(b"SQLite format 3\x00"):
        return False, "sqlite"
    if head.startswith(b"\x1f\x8b"):
        lname = path.name.lower()
        if lname.endswith((".tar.gz", ".tgz")):
            return False, "mmit-tar-gz"
        return False, "sqlite-gz"
    return False, "unknown"


def list_available_backups(backup_dir: Optional[str] = None) -> list[dict[str, Any]]:
    """List verifiable backup files in backup_dir with safe metadata only."""
    base = Path(backup_dir if backup_dir is not None else selfbackup.bdir()).resolve()
    if not base.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for entry in sorted(base.iterdir(), key=lambda p: p.name, reverse=True):
        name = entry.name
        if not _SAFE_NAME_RE.match(name):
            continue
        lname = name.lower()
        if not any(lname.endswith(suf) for suf in SUPPORTED_SUFFIXES):
            continue
        try:
            resolved = entry.resolve(strict=True)
            resolved.relative_to(base)
        except (OSError, ValueError):
            continue
        if not resolved.is_file():
            continue
        st = resolved.stat()
        encrypted, fmt = _detect_format_hint(resolved)
        out.append({
            "name": name,
            "size": int(st.st_size),
            "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(st.st_mtime)),
            "encrypted": encrypted,
            "format_hint": fmt,
        })
    return out


# ---------------------------------------------------------------- Scratch extraction & checks

def _extract_tar_gz_to_scratch(archive_bytes: bytes, scratch_dir: str) -> tuple[str, Optional[dict[str, Any]], bool]:
    """Safely extract itops.db and optional manifest.json into scratch_dir.

    Returns (scratch_db_path, manifest_dict_or_None, manifest_verified).
    """
    manifest: Optional[dict[str, Any]] = None
    manifest_verified = False
    extracted_hashes: dict[str, str] = {}
    db_path = os.path.join(scratch_dir, "restored.db")
    found_db = False

    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
        for member in tar.getmembers():
            mname = member.name
            if not member.isfile():
                raise ValueError(f"Non-regular archive member rejected: {mname!r}")
            if mname.startswith("/") or ".." in mname.split("/"):
                raise ValueError(f"Unsafe archive member path rejected: {mname!r}")
            if member.size > MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"Archive member exceeds size cap: {mname!r}")
            fh = tar.extractfile(member)
            if fh is None:
                raise ValueError(f"Unable to read archive member: {mname!r}")
            data = fh.read(MAX_DECOMPRESSED_BYTES + 1)
            if len(data) > MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"Archive member exceeds size cap: {mname!r}")

            if mname == "manifest.json":
                manifest = json.loads(data.decode("utf-8"))
            else:
                extracted_hashes[mname] = hashlib.sha256(data).hexdigest()
                if mname == "itops.db" or (not found_db and mname.endswith(".db")):
                    with open(db_path, "wb") as out_f:
                        out_f.write(data)
                    found_db = True

    if not found_db:
        raise ValueError("Database file (itops.db) missing from backup archive")

    if isinstance(manifest, dict) and isinstance(manifest.get("files"), dict):
        expected_files = manifest["files"]
        if set(expected_files.keys()) != set(extracted_hashes.keys()):
            raise ValueError("Manifest file list does not match archive contents")
        for arc_name, expected_sha in expected_files.items():
            if extracted_hashes.get(arc_name) != expected_sha:
                raise ValueError(f"Archive checksum mismatch for {arc_name}")
        manifest_verified = True

    return db_path, manifest, manifest_verified


def _unpack_backup_to_scratch(
    raw: bytes,
    backup_name: str,
    passphrase: str,
    scratch_dir: str,
) -> tuple[str, str, Optional[dict[str, Any]], bool]:
    """Decode/decrypt and extract a backup into scratch_dir.

    Returns (scratch_db_path, backup_format, manifest_or_None, manifest_verified).
    """
    if raw.startswith(selfbackup.MAGIC2):
        fmt = "mmitbk2"
        eff_pp = passphrase or selfbackup.passphrase()
        plain = selfbackup.decrypt(raw, eff_pp)
        db_path, manifest, man_ok = _extract_tar_gz_to_scratch(plain, scratch_dir)
        return db_path, fmt, manifest, man_ok

    if raw.startswith(selfbackup.MAGIC):
        fmt = "mmitbk1"
        eff_pp = passphrase or selfbackup.passphrase()
        plain = selfbackup.decrypt(raw, eff_pp)
        db_path, manifest, man_ok = _extract_tar_gz_to_scratch(plain, scratch_dir)
        return db_path, fmt, manifest, man_ok

    if raw.startswith(b"\x1f\x8b"):
        lname = backup_name.lower()
        if lname.endswith((".tar.gz", ".tgz")):
            db_path, manifest, man_ok = _extract_tar_gz_to_scratch(raw, scratch_dir)
            return db_path, "mmit-tar-gz", manifest, man_ok
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
                data = gz.read(MAX_DECOMPRESSED_BYTES + 1)
        except Exception as exc:
            raise ValueError(f"Corrupted gzip backup: {type(exc).__name__}") from None
        if len(data) > MAX_DECOMPRESSED_BYTES:
            raise ValueError("Decompressed backup exceeds size cap")
        db_path = os.path.join(scratch_dir, "restored.db")
        with open(db_path, "wb") as out_f:
            out_f.write(data)
        return db_path, "sqlite-gz", None, False

    if raw.startswith(b"SQLite format 3\x00"):
        db_path = os.path.join(scratch_dir, "restored.db")
        with open(db_path, "wb") as out_f:
            out_f.write(raw)
        return db_path, "sqlite", None, False

    db_path = os.path.join(scratch_dir, "restored.db")
    with open(db_path, "wb") as out_f:
        out_f.write(raw)
    return db_path, "unknown", None, False


def _open_scratch_ro(db_path: str):
    if db_backend.sqlcipher_active():
        return db_backend.connect_file(db_path)
    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    c = sqlite3.connect(uri, uri=True, timeout=15)
    c.row_factory = sqlite3.Row
    return c


def _list_tables_and_counts(conn_obj) -> dict[str, int]:
    rows = conn_obj.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    counts: dict[str, int] = {}
    for row in rows:
        tname = str(row[0])
        quoted = '"' + tname.replace('"', '""') + '"'
        stmt = "".join(("SELECT COUNT(*) FROM ", quoted))
        cnt = conn_obj.execute(stmt).fetchone()[0]
        counts[tname] = int(cnt)
    return counts


def _live_baseline_counts() -> dict[str, int]:
    with db.conn() as c:
        return _list_tables_and_counts(c)


def _check_parity(
    restored_counts: dict[str, int],
    manifest: Optional[dict[str, Any]],
    manifest_verified: bool,
) -> tuple[str, dict[str, Any]]:
    manifest_counts = (
        manifest.get("table_counts")
        if isinstance(manifest, dict) and isinstance(manifest.get("table_counts"), dict)
        else None
    )
    if manifest_counts is not None:
        baseline_source = "manifest"
        baseline_counts = {str(k): int(v) for k, v in manifest_counts.items()}
    else:
        baseline_source = "live_db"
        baseline_counts = _live_baseline_counts()

    restored_tables = set(restored_counts.keys())
    baseline_tables = set(baseline_counts.keys())
    missing_critical = sorted(t for t in CRITICAL_TABLES if t in baseline_tables and t not in restored_tables)
    missing_non_critical = sorted(
        t for t in (baseline_tables - restored_tables) if t not in CRITICAL_TABLES
    )

    core_table_counts: dict[str, dict[str, int]] = {}
    for t in CORE_PARITY_TABLES:
        if t in restored_counts or t in baseline_counts:
            core_table_counts[t] = {
                "restored": int(restored_counts.get(t, 0)),
                "baseline": int(baseline_counts.get(t, 0)),
            }

    manifest_count_mismatches: list[str] = []
    if baseline_source == "manifest":
        for t, exp_cnt in baseline_counts.items():
            if restored_counts.get(t) != exp_cnt:
                manifest_count_mismatches.append(t)

    if len(restored_counts) == 0 or missing_critical or manifest_count_mismatches:
        status = "fail"
    elif missing_non_critical:
        status = "warn"
    else:
        status = "pass"

    detail = {
        "baseline_source": baseline_source,
        "manifest_verified": bool(manifest_verified),
        "restored_table_count": len(restored_counts),
        "baseline_table_count": len(baseline_counts),
        "missing_critical_tables": missing_critical,
        "missing_non_critical_count": len(missing_non_critical),
        "manifest_count_mismatches": manifest_count_mismatches,
        "core_table_counts": core_table_counts,
    }
    return status, detail


def _verify_audit_chain_on_conn(conn_obj, table_names: set[str]) -> tuple[str, int, int, str]:
    """Verify audit hash-chain continuity on the restored scratch database.

    Supports native audit table (v1 and v2 SHA-256 hash chain) as well as
    standalone audit_log tables using prev_hash and entry_hash (or hash).

    Returns (status: pass|fail|empty, rows_checked, broken_links, detail).
    """
    # 1. Native MMIT audit table
    if "audit" in table_names:
        cols = {str(r[1]) for r in conn_obj.execute("PRAGMA table_info(audit)").fetchall()}
        if {"id", "ts", "who", "action", "prev_hash", "hash"}.issubset(cols):
            v2_from: Optional[int] = None
            if "settings" in table_names:
                m = conn_obj.execute(
                    "SELECT v FROM settings WHERE k=?", (auditlog.V2_MARK,)
                ).fetchone()
                if m and str(m[0]).isdigit():
                    v2_from = int(m[0])

            has_v2 = {"event_type", "outcome", "src_ip", "session_hash", "target", "chain_v"}.issubset(cols)
            if has_v2:
                rows = conn_obj.execute(
                    "SELECT id, ts, who, action, event_type, outcome, src_ip, session_hash, target, "
                    "prev_hash, hash, chain_v FROM audit WHERE hash IS NOT NULL ORDER BY id"
                ).fetchall()
            else:
                rows = conn_obj.execute(
                    "SELECT id, ts, who, action, prev_hash, hash FROM audit WHERE hash IS NOT NULL ORDER BY id"
                ).fetchall()

            if rows:
                prev = auditlog.GENESIS
                broken = 0
                first_bad: Optional[int] = None
                prev_id: Optional[int] = None
                id_gap: Optional[int] = None
                for r in rows:
                    rd = dict(r)
                    rid = int(rd["id"])
                    if prev_id is not None and rid != prev_id + 1 and id_gap is None:
                        id_gap = prev_id + 1
                    prev_id = rid
                    ver = 2 if (has_v2 and rd.get("chain_v") == 2) else 1
                    expected = auditlog.row_hash(prev, rd, ver)
                    bad_v2 = v2_from is not None and rid >= v2_from and ver != 2
                    if rd["prev_hash"] != prev or expected != rd["hash"] or bad_v2:
                        broken += 1
                        if first_bad is None:
                            first_bad = rid
                    prev = rd["hash"]
                if broken > 0 or id_gap is not None:
                    detail = f"audit chain broken: broken_links={broken}, first_bad_id={first_bad}, id_gap={id_gap}"
                    return "fail", len(rows), broken + (1 if id_gap is not None else 0), detail
                return "pass", len(rows), 0, f"Verified {len(rows)} sealed audit rows"

    # 2. Standalone audit_log table with prev_hash + entry_hash/hash
    if "audit_log" in table_names:
        cols = {str(r[1]) for r in conn_obj.execute("PRAGMA table_info(audit_log)").fetchall()}
        hash_col = "entry_hash" if "entry_hash" in cols else ("hash" if "hash" in cols else None)
        if hash_col and "prev_hash" in cols and "id" in cols:
            stmt = "".join(("SELECT id, prev_hash, ", hash_col, " AS entry_hash FROM audit_log ORDER BY id"))
            rows = conn_obj.execute(stmt).fetchall()
            if rows:
                prev = auditlog.GENESIS
                broken = 0
                first_bad = None
                for idx, r in enumerate(rows):
                    rd = dict(r)
                    eh = str(rd.get("entry_hash") or "")
                    ph = str(rd.get("prev_hash") or "")
                    if not eh:
                        broken += 1
                        first_bad = first_bad or rd["id"]
                    elif idx == 0:
                        if ph not in ("", auditlog.GENESIS):
                            broken += 1
                            first_bad = first_bad or rd["id"]
                    elif ph != prev:
                        broken += 1
                        first_bad = first_bad or rd["id"]
                    prev = eh
                if broken > 0:
                    return "fail", len(rows), broken, f"audit_log chain broken: broken_links={broken}, first_bad_id={first_bad}"
                return "pass", len(rows), 0, f"Verified {len(rows)} audit_log rows"

    return "empty", 0, 0, "No sealed audit rows found in restored database"


# ---------------------------------------------------------------- Evidence Vault Emission (CP-9)

def _emit_cp9_evidence(
    org_id: int,
    run_id: int,
    actor: str,
    report: dict[str, Any],
) -> tuple[int, str]:
    """Emit a structured JSON CP-9 evidence artifact and link to CP-9 & CP-9(1)."""
    payload = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    assessment_ref = f"backup-restore-verify:org-{int(org_id)}:run-{int(run_id)}"
    title = f"Backup Restore Verification Run #{int(run_id)} ({report['backup_name']})"
    filename = f"cp9-backup-restore-verify-org{int(org_id)}-run{int(run_id)}.json"

    existing = db.q(
        "SELECT id, sha256 FROM evidence_vault_artifacts WHERE org_id=? AND assessment_ref=? ORDER BY id DESC LIMIT 1",
        (int(org_id), assessment_ref),
        one=True,
    )
    if existing and str(existing.get("sha256") or "") == digest:
        aid = int(existing["id"])
    else:
        art = evidence_auto.ingest_evidence_artifact(
            org_id=int(org_id),
            filename=filename,
            data=payload,
            uploaded_by=actor,
            title=title,
            content_type="application/json",
            framework_key="nist-800-53",
            control_id="CP-9",
            assessment_ref=assessment_ref,
            notes=(
                f"Automated non-destructive backup restore verification: status={report['status']} "
                f"integrity_ok={report['integrity_ok']} parity={report['parity_status']} "
                f"audit_chain={report['audit_chain_status']}"
            ),
        )
        aid = int(art["id"])

    for cid in ("CP-9", "CP-9(1)"):
        evidence_auto.link_artifact_control(
            org_id=int(org_id),
            artifact_id=aid,
            framework_key="nist-800-53",
            control_id=cid,
            assessment_ref=assessment_ref,
            linked_by=actor,
        )

    return aid, digest


# ---------------------------------------------------------------- Core Verification Runner

def run_restore_verification(
    org_id: int,
    backup_name: str,
    *,
    passphrase: str = "",
    actor: str = "system",
    backup_dir: Optional[str] = None,
) -> dict[str, Any]:
    """Run non-destructive restore verification in an isolated scratch directory.

    Raises ValueError on invalid/traversal filename and FileNotFoundError if
    the backup file does not exist. All corruption/decryption/chain failures
    are captured cleanly as status=fail with guaranteed scratch cleanup.
    """
    oid = int(org_id)
    target_path = _resolve_backup_path(backup_name, backup_dir=backup_dir)
    safe_name = target_path.name
    t0 = time.monotonic()
    ts = now()

    raw = target_path.read_bytes()
    backup_sha256 = hashlib.sha256(raw).hexdigest()

    backup_format = "unknown"
    integrity_ok = False
    integrity_detail = ""
    table_count = 0
    parity_status = "fail"
    parity_detail: dict[str, Any] = {}
    audit_chain_status = "fail"
    audit_rows_checked = 0
    audit_broken_links = 0
    audit_detail = ""
    scratch_cleaned = False
    scratch_dir = tempfile.mkdtemp(prefix="mmit-restore-verify-")

    try:
        try:
            scratch_db, backup_format, manifest, manifest_verified = _unpack_backup_to_scratch(
                raw, safe_name, passphrase, scratch_dir
            )
            conn_obj = _open_scratch_ro(scratch_db)
            try:
                chk_rows = conn_obj.execute("PRAGMA integrity_check").fetchall()
                chk_vals = [str(r[0]) for r in chk_rows]
                if len(chk_vals) == 1 and chk_vals[0].strip().lower() == "ok":
                    integrity_ok = True
                    integrity_detail = "ok"
                else:
                    integrity_ok = False
                    integrity_detail = "; ".join(chk_vals)[:1000] or "integrity_check failed"

                if integrity_ok:
                    restored_counts = _list_tables_and_counts(conn_obj)
                    table_count = len(restored_counts)
                    parity_status, parity_detail = _check_parity(
                        restored_counts, manifest, manifest_verified
                    )
                    audit_chain_status, audit_rows_checked, audit_broken_links, audit_detail = (
                        _verify_audit_chain_on_conn(conn_obj, set(restored_counts.keys()))
                    )
                else:
                    parity_status = "fail"
                    parity_detail = {"error": "skipped due to failed integrity_check"}
                    audit_chain_status = "fail"
                    audit_detail = "skipped due to failed integrity_check"
            finally:
                conn_obj.close()
        except Exception as exc:
            integrity_ok = False
            msg = str(exc)
            if passphrase and passphrase in msg:
                msg = msg.replace(passphrase, "[REDACTED]")
            integrity_detail = f"{type(exc).__name__}: {msg}"[:1000]
            parity_status = "fail"
            parity_detail = {"error": integrity_detail}
            audit_chain_status = "fail"
            audit_detail = "skipped due to restore error"
    finally:
        if os.path.exists(scratch_dir):
            shutil.rmtree(scratch_dir, ignore_errors=False)
        scratch_cleaned = not os.path.exists(scratch_dir)

    duration_ms = max(1, int((time.monotonic() - t0) * 1000))
    overall_status = (
        "pass"
        if (
            integrity_ok
            and parity_status in ("pass", "warn")
            and audit_chain_status in ("pass", "empty")
            and scratch_cleaned
        )
        else "fail"
    )

    parity_json = json.dumps(parity_detail, sort_keys=True)
    run_id = db.ex(
        "INSERT INTO backup_restore_tests("
        "org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, integrity_detail, "
        "table_count, parity_status, parity_json, audit_chain_status, audit_rows_checked, "
        "duration_ms, scratch_cleaned, evidence_artifact_id, evidence_sha256, actor, created_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,'',?,?)",
        (
            oid,
            safe_name,
            backup_sha256,
            backup_format,
            overall_status,
            1 if integrity_ok else 0,
            integrity_detail,
            table_count,
            parity_status,
            parity_json,
            audit_chain_status,
            audit_rows_checked,
            duration_ms,
            1 if scratch_cleaned else 0,
            actor,
            ts,
        ),
    )

    report = {
        "schema": "mmit.cp9.backup_restore_verification.v1",
        "control_framework": "nist-800-53",
        "controls": ["CP-9", "CP-9(1)"],
        "run_id": int(run_id),
        "org_id": oid,
        "backup_name": safe_name,
        "backup_sha256": backup_sha256,
        "backup_format": backup_format,
        "status": overall_status,
        "integrity_ok": integrity_ok,
        "parity_status": parity_status,
        "audit_chain_status": audit_chain_status,
        "checks": {
            "integrity_check": {
                "ok": integrity_ok,
                "detail": integrity_detail,
            },
            "table_row_parity": {
                "status": parity_status,
                "table_count": table_count,
                "detail": parity_detail,
            },
            "audit_hash_chain": {
                "status": audit_chain_status,
                "rows_checked": audit_rows_checked,
                "broken_links": audit_broken_links,
                "detail": audit_detail,
            },
        },
        "scratch_cleaned": scratch_cleaned,
        "duration_ms": duration_ms,
        "actor": actor,
        "verified_at": ts,
    }
    artifact_id, evidence_sha = _emit_cp9_evidence(oid, int(run_id), actor, report)
    db.ex(
        "UPDATE backup_restore_tests SET evidence_artifact_id=?, evidence_sha256=? WHERE id=? AND org_id=?",
        (artifact_id, evidence_sha, int(run_id), oid),
    )
    try:
        from . import auto_evidence
        auto_evidence.register_existing_evidence_event(
            org_id=oid,
            event_type="backup_restore_verify",
            source_id=f"restore-test:{int(run_id)}",
            title=f"Backup Restore Verification Run #{int(run_id)} ({safe_name})",
            summary=(
                f"Status={overall_status} integrity_ok={integrity_ok} "
                f"parity={parity_status} audit_chain={audit_chain_status}"
            ),
            sha256=evidence_sha,
            evidence_artifact_id=artifact_id,
            actor=actor,
            controls=("CP-9", "CP-9(1)"),
        )
    except Exception:
        pass

    return {
        "id": int(run_id),
        "org_id": oid,
        "backup_name": safe_name,
        "backup_sha256": backup_sha256,
        "backup_format": backup_format,
        "status": overall_status,
        "integrity_ok": integrity_ok,
        "integrity_detail": integrity_detail,
        "table_count": table_count,
        "parity_status": parity_status,
        "parity_json": parity_json,
        "audit_chain_status": audit_chain_status,
        "audit_rows_checked": audit_rows_checked,
        "duration_ms": duration_ms,
        "scratch_cleaned": scratch_cleaned,
        "scratch_dir": scratch_dir,
        "evidence_artifact_id": artifact_id,
        "evidence_sha256": evidence_sha,
        "actor": actor,
        "created_at": ts,
    }


# ---------------------------------------------------------------- Scheduled CP-9 Restore Verification

def _utc_now(now_dt: Optional[dt.datetime] = None) -> dt.datetime:
    if now_dt is None:
        return dt.datetime.now(dt.timezone.utc)
    if now_dt.tzinfo is None:
        return now_dt.replace(tzinfo=dt.timezone.utc)
    return now_dt.astimezone(dt.timezone.utc)


def _iso_utc(ts: dt.datetime) -> str:
    return _utc_now(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_next_run(cadence: str, now_dt: Optional[dt.datetime] = None) -> str:
    cad = (cadence or "disabled").strip().lower()
    if cad not in VALID_CADENCES or cad == "disabled":
        return ""
    base = _utc_now(now_dt)
    delta = dt.timedelta(days=7) if cad == "weekly" else dt.timedelta(days=30)
    return _iso_utc(base + delta)


def _validate_selector(selector: str) -> str:
    sel = (selector or "latest").strip()
    if not sel or sel.lower() == "latest":
        return "latest"
    if "/" in sel or "\\" in sel or ".." in sel or "\x00" in sel:
        raise ValueError("Invalid backup selector")
    if not _SAFE_SELECTOR_RE.match(sel):
        raise ValueError("Backup selector must be 'latest' or a safe filename/glob pattern")
    return sel


def get_restore_schedule(org_id: int) -> dict[str, Any]:
    oid = int(org_id)
    row = db.q(
        "SELECT org_id, enabled, cadence, backup_selector, alert_on_failure, "
        "last_run_at, next_run_at, last_status, last_run_id, updated_by, updated_at "
        "FROM backup_restore_schedules WHERE org_id=?",
        (oid,),
        one=True,
    )
    if row:
        d = dict(row)
        d["enabled"] = int(d.get("enabled") or 0)
        d["alert_on_failure"] = int(d.get("alert_on_failure") or 0)
        return d
    return {
        "org_id": oid,
        "enabled": 0,
        "cadence": "disabled",
        "backup_selector": "latest",
        "alert_on_failure": 1,
        "last_run_at": "",
        "next_run_at": "",
        "last_status": "",
        "last_run_id": None,
        "updated_by": "",
        "updated_at": "",
    }


def save_restore_schedule(
    org_id: int,
    *,
    cadence: str,
    backup_selector: str = "latest",
    alert_on_failure: bool = True,
    actor: str = "system",
    now_dt: Optional[dt.datetime] = None,
) -> dict[str, Any]:
    oid = int(org_id)
    cad = (cadence or "disabled").strip().lower()
    if cad not in VALID_CADENCES:
        raise ValueError(f"cadence must be one of: {', '.join(VALID_CADENCES)}")
    sel = _validate_selector(backup_selector)
    enabled = 0 if cad == "disabled" else 1
    alert_flag = 1 if alert_on_failure else 0
    ts_dt = _utc_now(now_dt)
    ts_iso = _iso_utc(ts_dt)
    nxt = compute_next_run(cad, now_dt=ts_dt) if enabled else ""

    existing = db.q(
        "SELECT last_run_at, last_status, last_run_id FROM backup_restore_schedules WHERE org_id=?",
        (oid,),
        one=True,
    )
    last_run_at = str(existing["last_run_at"] or "") if existing else ""
    last_status = str(existing["last_status"] or "") if existing else ""
    last_run_id = existing["last_run_id"] if existing else None

    db.ex(
        "INSERT INTO backup_restore_schedules("
        "org_id, enabled, cadence, backup_selector, alert_on_failure, "
        "last_run_at, next_run_at, last_status, last_run_id, updated_by, updated_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(org_id) DO UPDATE SET "
        "enabled=excluded.enabled, cadence=excluded.cadence, backup_selector=excluded.backup_selector, "
        "alert_on_failure=excluded.alert_on_failure, next_run_at=excluded.next_run_at, "
        "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (oid, enabled, cad, sel, alert_flag, last_run_at, nxt, last_status, last_run_id, str(actor or "system"), ts_iso),
    )
    return get_restore_schedule(oid)


def _select_backup_for_schedule(
    backup_selector: str,
    backup_dir: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    backups = list_available_backups(backup_dir=backup_dir)
    if not backups:
        return None
    backups.sort(key=lambda b: (b.get("mtime") or "", b.get("name") or ""), reverse=True)
    sel = (backup_selector or "latest").strip()
    if not sel or sel.lower() == "latest":
        return backups[0]
    if any(ch in sel for ch in ("*", "?")):
        for b in backups:
            if fnmatch.fnmatch(b["name"], sel):
                return b
        return None
    for b in backups:
        if b["name"] == sel:
            return b
    low = sel.lower()
    for b in backups:
        if low in b["name"].lower():
            return b
    return None


def _emit_schedule_failure_alert(
    org_id: int,
    backup_name: str,
    detail: str,
    *,
    run_id: Optional[int] = None,
) -> None:
    safe_detail = str(detail or "verification failed")[:300]
    msg = (
        f"Scheduled CP-9 backup restore test FAILED for org {int(org_id)} "
        f"(backup={backup_name or 'none'}, run={run_id or 'n/a'}): {safe_detail}"
    )
    dkey = f"cp9-sched-{int(org_id)}-{run_id or 'nobackup'}"
    alerts.fire(
        "BACKUP_RESTORE_TEST_FAILED",
        "critical",
        msg,
        org_id=int(org_id),
        dedupe_key=dkey,
    )
    try:
        audit(
            {"username": "scheduler:cp9", "org_id": int(org_id)},
            msg,
        )
    except Exception:
        pass


def run_due_restore_schedules(
    db_path: Optional[str] = None,
    *,
    now_dt: Optional[dt.datetime] = None,
    backup_dir: Optional[str] = None,
    passphrase: str = "",
) -> list[dict[str, Any]]:
    """Execute all due org-scoped CP-9 restore verification schedules.

    Accepts an optional `now_dt` for deterministic testing and optional
    `db_path`/`backup_dir` overrides. Never runs when disabled (off by default).
    """
    prev_db = os.environ.get("ITOPS_DB")
    if db_path:
        os.environ["ITOPS_DB"] = str(db_path)
    try:
        cur_dt = _utc_now(now_dt)
        cur_iso = _iso_utc(cur_dt)
        due_rows = db.q(
            "SELECT org_id, enabled, cadence, backup_selector, alert_on_failure, "
            "last_run_at, next_run_at, last_status, last_run_id "
            "FROM backup_restore_schedules "
            "WHERE enabled=1 AND cadence IN ('weekly','monthly') AND next_run_at != '' AND next_run_at <= ? "
            "ORDER BY org_id",
            (cur_iso,),
        )
        results: list[dict[str, Any]] = []
        for sched in due_rows:
            oid = int(sched["org_id"])
            cad = str(sched["cadence"])
            sel = str(sched["backup_selector"] or "latest")
            want_alert = bool(int(sched.get("alert_on_failure") or 0))
            nxt_iso = compute_next_run(cad, now_dt=cur_dt)

            chosen = _select_backup_for_schedule(sel, backup_dir=backup_dir)
            if not chosen:
                db.ex(
                    "UPDATE backup_restore_schedules SET last_run_at=?, next_run_at=?, last_status='fail', updated_at=? "
                    "WHERE org_id=?",
                    (cur_iso, nxt_iso, cur_iso, oid),
                )
                if want_alert:
                    _emit_schedule_failure_alert(
                        oid,
                        sel,
                        f"No eligible backup matched selector {sel!r}",
                        run_id=None,
                    )
                results.append({
                    "org_id": oid,
                    "status": "fail",
                    "run_id": None,
                    "backup_name": "",
                    "reason": f"No eligible backup matched selector {sel!r}",
                    "alerted": want_alert,
                    "next_run_at": nxt_iso,
                })
                continue

            res = run_restore_verification(
                oid,
                chosen["name"],
                passphrase=passphrase,
                actor="scheduler:cp9",
                backup_dir=backup_dir,
            )
            db.ex(
                "UPDATE backup_restore_schedules SET last_run_at=?, next_run_at=?, last_status=?, last_run_id=?, updated_at=? "
                "WHERE org_id=?",
                (cur_iso, nxt_iso, res["status"], int(res["id"]), cur_iso, oid),
            )
            alerted = False
            if res["status"] == "fail" and want_alert:
                _emit_schedule_failure_alert(
                    oid,
                    res["backup_name"],
                    res.get("integrity_detail") or f"parity={res.get('parity_status')} chain={res.get('audit_chain_status')}",
                    run_id=int(res["id"]),
                )
                alerted = True
            results.append({
                "org_id": oid,
                "status": res["status"],
                "run_id": int(res["id"]),
                "backup_name": res["backup_name"],
                "evidence_artifact_id": res.get("evidence_artifact_id"),
                "evidence_sha256": res.get("evidence_sha256"),
                "alerted": alerted,
                "next_run_at": nxt_iso,
            })
        return results
    finally:
        if db_path:
            if prev_db is None:
                os.environ.pop("ITOPS_DB", None)
            else:
                os.environ["ITOPS_DB"] = prev_db


def tick() -> None:
    """Periodic Phase-4 scheduler hook for due CP-9 backup restore verification schedules."""
    try:
        run_due_restore_schedules()
    except Exception:
        pass


# ---------------------------------------------------------------- Query & Summary Rollup

def _build_summary(org_id: int, all_rows: list[dict[str, Any]]) -> dict[str, Any]:
    org_row = db.q("SELECT name FROM orgs WHERE id=?", (int(org_id),), one=True)
    org_name = str(org_row["name"]) if org_row else f"Org {int(org_id)}"
    total = len(all_rows)
    passed = sum(1 for r in all_rows if r["status"] == "pass")
    failed = sum(1 for r in all_rows if r["status"] == "fail")
    pass_rate = round((passed / total) * 100.0, 1) if total else 0.0
    latest = all_rows[0] if all_rows else None
    return {
        "org_id": int(org_id),
        "org_name": org_name,
        "total_runs": total,
        "passed": passed,
        "failed": failed,
        "pass_rate_pct": pass_rate,
        "latest_run": latest,
    }


def list_restore_tests(
    org_id: int,
    *,
    status: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    all_rows = db.q(
        "SELECT id, org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, "
        "integrity_detail, table_count, parity_status, parity_json, audit_chain_status, "
        "audit_rows_checked, duration_ms, scratch_cleaned, evidence_artifact_id, "
        "evidence_sha256, actor, created_at "
        "FROM backup_restore_tests WHERE org_id=? ORDER BY id DESC",
        (int(org_id),),
    )
    summary = _build_summary(int(org_id), all_rows)

    st_f = (status or "").strip().lower()
    q_f = (q_text or "").strip().lower()
    filtered: list[dict[str, Any]] = []
    for r in all_rows:
        if st_f and r["status"] != st_f:
            continue
        if q_f:
            hay = " ".join(
                str(r.get(k) or "")
                for k in ("backup_name", "backup_format", "status", "parity_status", "audit_chain_status", "actor", "evidence_sha256")
            ).lower()
            if q_f not in hay:
                continue
        filtered.append(r)
    return filtered, summary


# ---------------------------------------------------------------- Formula-safe Exports

def build_restore_tests_csv(org_id: int, *, status: str = "", q_text: str = "") -> bytes:
    rows, _ = list_restore_tests(org_id, status=status, q_text=q_text)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Run ID", "Backup Name", "Backup SHA-256", "Format", "Status",
        "Integrity OK", "Integrity Detail", "Table Count", "Parity Status",
        "Audit Chain Status", "Audit Rows Checked", "Duration (ms)",
        "Scratch Cleaned", "Evidence Artifact ID", "Evidence SHA-256",
        "Actor", "Created At",
    ])
    for r in rows:
        w.writerow([
            _formula_safe(r["id"]),
            _formula_safe(r["backup_name"]),
            _formula_safe(r["backup_sha256"]),
            _formula_safe(r["backup_format"]),
            _formula_safe(r["status"]),
            "yes" if r["integrity_ok"] else "no",
            _formula_safe(r["integrity_detail"]),
            _formula_safe(r["table_count"]),
            _formula_safe(r["parity_status"]),
            _formula_safe(r["audit_chain_status"]),
            _formula_safe(r["audit_rows_checked"]),
            _formula_safe(r["duration_ms"]),
            "yes" if r["scratch_cleaned"] else "no",
            _formula_safe(r["evidence_artifact_id"]),
            _formula_safe(r["evidence_sha256"]),
            _formula_safe(r["actor"]),
            _formula_safe(r["created_at"]),
        ])
    return buf.getvalue().encode("utf-8")


def build_restore_tests_json(org_id: int, *, status: str = "", q_text: str = "") -> bytes:
    rows, summary = list_restore_tests(org_id, status=status, q_text=q_text)
    doc = {
        "schema": "mmit.backup_restore_tests.export.v1",
        "summary": summary,
        "count": len(rows),
        "items": rows,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


# ---------------------------------------------------------------- UI Routes

@router.get("/backups/restore-tests", response_class=HTMLResponse)
def ui_backup_restore_tests(
    request: Request,
    status: str = "",
    q: str = "",
    msg: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    q_clean = q.strip()[:120]
    rows, summary = list_restore_tests(org_id, status=st_clean, q_text=q_clean)
    backups = list_available_backups()
    schedule = get_restore_schedule(org_id)
    return render(
        request,
        "backup_restore_tests.html",
        u,
        summary=summary,
        runs=rows,
        backups=backups,
        schedule=schedule,
        can_write=_can_write(u, org_id),
        filter_status=st_clean,
        filter_q=q_clean,
        msg=msg,
    )


@router.post("/backups/restore-tests/run")
def ui_backup_restore_tests_run(
    backup_name: str = Form(...),
    passphrase: str = Form(""),
    u=Depends(user),
):
    org_id = _require_write(u)
    actor = str(u.get("username") or "unknown")
    try:
        res = run_restore_verification(
            org_id,
            backup_name,
            passphrase=passphrase,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Backup file not found") from None

    audit(
        u,
        f"Ran non-destructive backup restore verification org={org_id} backup={res['backup_name']} "
        f"status={res['status']} integrity={int(res['integrity_ok'])} parity={res['parity_status']} "
        f"audit_chain={res['audit_chain_status']} evidence={res['evidence_sha256'][:12]}",
    )
    return go(
        "/backups/restore-tests",
        f"Restore test #{res['id']} ({res['backup_name']}): {res['status'].upper()}",
    )

@router.post("/backups/restore-tests/schedule")
def ui_backup_restore_tests_schedule(
    cadence: str = Form("disabled"),
    backup_selector: str = Form("latest"),
    alert_on_failure: str = Form(""),
    u=Depends(user),
):
    org_id = _require_write(u)
    actor = str(u.get("username") or "unknown")
    want_alert = str(alert_on_failure or "").strip().lower() in ("1", "true", "on", "yes")
    try:
        sched = save_restore_schedule(
            org_id,
            cadence=cadence,
            backup_selector=backup_selector,
            alert_on_failure=want_alert,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    audit(
        u,
        f"Updated scheduled backup restore verification org={org_id} "
        f"cadence={sched['cadence']} selector={sched['backup_selector']} "
        f"alert_on_failure={sched['alert_on_failure']}",
    )
    return go(
        "/backups/restore-tests",
        f"Restore verification schedule updated: {sched['cadence'].title()}",
    )



@router.get("/backups/restore-tests/export.csv")
def ui_backup_restore_tests_export_csv(
    status: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    data = build_restore_tests_csv(org_id, status=status, q_text=q)
    audit(u, f"Exported backup restore verification CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-backup-restore-tests-org{org_id}.csv"'},
    )


@router.get("/backups/restore-tests/export.json")
def ui_backup_restore_tests_export_json(
    status: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    data = build_restore_tests_json(org_id, status=status, q_text=q)
    audit(u, f"Exported backup restore verification JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-backup-restore-tests-org{org_id}.json"'},
    )


# ---------------------------------------------------------------- Integrator REST API

@router.get("/api/v1/backups/restore-tests")
def api_list_backup_restore_tests(
    request: Request,
    status: Optional[str] = None,
    q: Optional[str] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    st_clean = (status or "").strip().lower()
    if st_clean and st_clean not in VALID_STATUSES:
        raise ApiError(400, "invalid_parameter", "status must be 'pass' or 'fail'")
    q_clean = (q or "").strip()[:120]

    rows, summary = list_restore_tests(target_org, status=st_clean, q_text=q_clean)
    resp = apiq.listing_py(
        request,
        tok,
        "backup_restore_tests",
        rows,
        COLS_BACKUP_RESTORE_TESTS,
        KEEP_BACKUP_RESTORE_TESTS,
    )
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


def audit_backup_restore_resilience(
    max_job_age_hours: int = 48,
    max_restore_age_days: int = 30,
) -> dict:
    """NIST SP 800-53 CP-9/CP-9(1)/CP-10, ISO 27001 A.8.13 & SOC 2 A1.2 Backup Resilience, TLS Transport & Restore-Verification Auditor."""
    now_dt = dt.datetime.now(dt.timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_job_age_hours = max(1, min(int(max_job_age_hours or 48), 720))
    max_restore_age_days = max(1, min(int(max_restore_age_days or 30), 365))

    def _safe_rows(sql: str) -> list:
        try:
            return db.q(sql) or []
        except Exception:
            return []

    def _parse_iso(ts: str):
        if not ts:
            return None
        s = str(ts).strip().replace("Z", "+00:00")
        for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                d = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s[:19], fmt)
                return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
            except Exception:
                continue
        return None

    sources = _safe_rows("SELECT id, name, vendor, url, verify_tls, enabled FROM backup_sources ORDER BY id")
    jobs = _safe_rows("SELECT id, source_id, name, target, status, last_run FROM backup_jobs ORDER BY id")
    restores = _safe_rows(
        "SELECT id, org_id, backup_name, status, integrity_ok, parity_status, audit_chain_status, created_at "
        "FROM backup_restore_tests ORDER BY id DESC"
    )
    schedules = _safe_rows(
        "SELECT org_id, enabled, cadence, alert_on_failure, last_status, last_run_at FROM backup_restore_schedules ORDER BY org_id"
    )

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

    # 1. Backup Source TLS Verification (SC-8 / CP-9)
    unverified_tls_sources = 0
    for src in sources:
        if int(src.get("enabled") or 0) == 1 and int(src.get("verify_tls") or 0) == 0:
            unverified_tls_sources += 1
            _add(
                "high",
                "NIST SC-8 / CP-9",
                "BACKUP_SOURCE_TLS_UNVERIFIED",
                f"backup-source-{src['id']}:{src.get('name') or 'source'}",
                f"Enabled backup source '{src.get('name')}' ({src.get('vendor') or 'generic'}) disables TLS certificate verification.",
                "Enable TLS verification and pin trusted CA certificate for backup repository connections.",
            )

    # 2. Backup Job Execution Health & Freshness (CP-9 / SOC 2 A1.2)
    failed_jobs = 0
    stale_jobs = 0
    for job in jobs:
        st = str(job.get("status") or "").strip().lower()
        jlabel = f"backup-job-{job['id']}:{job.get('name') or job.get('target') or 'job'}"
        if st in ("failed", "error", "critical"):
            failed_jobs += 1
            _add(
                "critical",
                "NIST CP-9 / SOC 2 A1.2",
                "BACKUP_JOB_FAILED",
                jlabel,
                f"Backup job '{job.get('name')}' for target '{job.get('target')}' is in '{st}' state.",
                "Investigate backup job failure logs, resolve storage/auth issues, and verify a clean full backup.",
            )
        dt_run = _parse_iso(job.get("last_run") or "")
        age_h = ((now_dt - dt_run).total_seconds() / 3600.0) if dt_run else None
        if age_h is None or age_h > max_job_age_hours:
            stale_jobs += 1
            _add(
                "high",
                "NIST CP-9 / ISO 27001 A.8.13",
                "BACKUP_JOB_STALE",
                jlabel,
                f"Backup job '{job.get('name')}' last ran {round(age_h, 1) if age_h is not None else 'never'}h ago (threshold {max_job_age_hours}h).",
                "Confirm backup scheduler health and ensure backups meet RPO cadence.",
            )

    # 3. Restore-Test Verification, Parity & Audit Hash-Chain (CP-9(1) / AU-9)
    failed_restores = 0
    broken_chains = 0
    newest_pass_dt = None
    for r in restores:
        rst = str(r.get("status") or "").strip().lower()
        int_ok = int(r.get("integrity_ok") or 0)
        par = str(r.get("parity_status") or "").strip().lower()
        achain = str(r.get("audit_chain_status") or "").strip().lower()
        rlabel = f"restore-test-{r['id']}:{r.get('backup_name') or 'backup'}"

        if rst not in ("pass", "passed", "ok", "success") or int_ok == 0 or par == "fail":
            failed_restores += 1
            _add(
                "critical",
                "NIST CP-9(1) / CP-10",
                "BACKUP_RESTORE_INTEGRITY_FAILED",
                rlabel,
                f"Restore test for '{r.get('backup_name')}' failed verification (status={rst}, integrity_ok={int_ok}, parity={par}).",
                "Quarantine corrupt backup artifact, verify storage media health, and re-run restore drill on latest clean snapshot.",
            )
        else:
            dt_c = _parse_iso(r.get("created_at") or "")
            if dt_c and (newest_pass_dt is None or dt_c > newest_pass_dt):
                newest_pass_dt = dt_c

        if achain in ("fail", "failed", "broken", "tampered", "invalid"):
            broken_chains += 1
            _add(
                "critical",
                "NIST AU-9 / CP-9(1)",
                "BACKUP_RESTORE_AUDIT_CHAIN_BROKEN",
                rlabel,
                f"Restored backup '{r.get('backup_name')}' failed immutable audit hash-chain check ({achain}).",
                "Trigger incident response review for potential backup tampering and verify immutable WORM retention.",
            )

    stale_restore_drill = 0
    if restores:
        if newest_pass_dt is None or (now_dt - newest_pass_dt).days > max_restore_age_days:
            stale_restore_drill = 1
            age_d = (now_dt - newest_pass_dt).days if newest_pass_dt else "none"
            _add(
                "high",
                "NIST CP-9(1) / SOC 2 A1.2",
                "BACKUP_RESTORE_TEST_STALE",
                "restore-drills:latest",
                f"No passing backup restore verification drill within the last {max_restore_age_days} days (latest pass age: {age_d}).",
                "Execute a non-destructive restore verification drill and archive SHA-256 CP-9 evidence.",
            )

    # 4. Automated Restore-Test Schedule Coverage (CP-9(1))
    disabled_schedules = 0
    alerts_off_schedules = 0
    for sc in schedules:
        if int(sc.get("enabled") or 0) == 0 or str(sc.get("cadence") or "").strip().lower() == "disabled":
            disabled_schedules += 1
            _add(
                "medium",
                "NIST CP-9(1)",
                "BACKUP_RESTORE_SCHEDULE_DISABLED",
                f"org-{sc.get('org_id')}:restore-schedule",
                f"Automated backup restore-verification schedule for org {sc.get('org_id')} is disabled.",
                "Enable weekly or monthly automated non-destructive restore verification.",
            )
        elif int(sc.get("alert_on_failure") or 0) == 0:
            alerts_off_schedules += 1
            _add(
                "low",
                "NIST CP-9(1) / SI-4",
                "BACKUP_RESTORE_ALERTS_OFF",
                f"org-{sc.get('org_id')}:restore-schedule",
                f"Automated restore schedule for org {sc.get('org_id')} has failure alerting disabled.",
                "Enable alert_on_failure so restore regressions page operations immediately.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 CP-9 / CP-9(1) / CP-10 / AU-9",
            "ISO 27001 A.8.13 (Information Backup & Restore Testing)",
            "SOC 2 A1.2 (Backup & Recovery Resilience)",
        ],
        "thresholds": {
            "max_job_age_hours": max_job_age_hours,
            "max_restore_age_days": max_restore_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "backup_sources_total": len(sources),
            "unverified_tls_sources": unverified_tls_sources,
            "backup_jobs_total": len(jobs),
            "failed_jobs": failed_jobs,
            "stale_jobs": stale_jobs,
            "restore_tests_total": len(restores),
            "failed_restores": failed_restores,
            "broken_audit_chains": broken_chains,
            "stale_restore_drill": stale_restore_drill,
            "schedules_total": len(schedules),
            "disabled_schedules": disabled_schedules,
            "alerts_off_schedules": alerts_off_schedules,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _backup_restore_resilience_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Backup Resilience, TLS Transport & Restore-Verification Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Backup Sources:** {s['backup_sources_total']} total ({s['unverified_tls_sources']} TLS-unverified)",
        f"- **Backup Jobs:** {s['backup_jobs_total']} total ({s['failed_jobs']} failed, {s['stale_jobs']} stale)",
        f"- **Restore Tests:** {s['restore_tests_total']} total ({s['failed_restores']} failed, {s['broken_audit_chains']} broken audit chains, stale_drill={s['stale_restore_drill']})",
        f"- **Automated Schedules:** {s['schedules_total']} total ({s['disabled_schedules']} disabled, {s['alerts_off_schedules']} alerts off)",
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
        lines.append("| clean | CP-9 / A.8.13 | CLEAN | backups | Zero backup resilience, TLS transport, or restore-verification findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/backup-restore-resilience-audit")
def api_backup_restore_resilience_audit(
    request: Request,
    max_job_age_hours: int = 48,
    max_restore_age_days: int = 30,
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse
    from ..main import require

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_backup_restore_resilience(
        max_job_age_hours=max_job_age_hours,
        max_restore_age_days=max_restore_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_backup_restore_resilience_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
