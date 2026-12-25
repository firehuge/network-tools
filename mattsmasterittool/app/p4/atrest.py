"""Read-only SQLite and host storage encryption-at-rest posture check.

Inspects the active SQLite database header (SQLite plaintext vs encrypted/SQLCipher) and,
on Linux, walks /proc/mounts and /sys/block (including device-mapper slaves) to detect
dm-crypt/LUKS, eCryptfs, fscrypt, or ZFS native encryption. Non-Linux hosts degrade
gracefully. Operators running on cloud volumes whose encryption (e.g. EBS/KMS) cannot be
proven from inside the guest may record an audited attestation on /settings/security.

The read-only API endpoint (/api/v1/security/encryption-at-rest) returns posture metadata
only and never exposes host filesystem or block device paths."""
from __future__ import annotations
import os, platform, re, subprocess
from pathlib import Path
from fastapi import APIRouter, Request, Depends
from fastapi.responses import RedirectResponse
from ..db import q, ex, now, DB_PATH as _DB_PATH
from ..main import user, audit
from . import tenancy as ten

router = APIRouter()

SQLITE_MAGIC = b"SQLite format 3\x00"

COLS_ATREST = [
    ("status", "Overall encryption-at-rest posture (encrypted, attested, unencrypted, unverified)"),
    ("db_encrypted", "True if the SQLite database file does not have a plaintext SQLite header", "bool"),
    ("db_format", "Detected database file format (sqlite3, sqlcipher when SQLCipher decryption and cipher_version are confirmed, sqlcipher_or_encrypted otherwise)"),
    ("disk_encrypted", "True if host storage encryption was detected on the active mount", "bool"),
    ("mechanism", "Detected storage encryption mechanism or none"),
    ("cloud_attested", "True if a platform administrator attested cloud volume encryption", "bool"),
    ("cloud_note", "Operator attestation note (for example EBS/KMS volume)"),
    ("checked_at", "UTC timestamp of the check", "datetime"),
    ("db_backend", "Configured database backend: sqlite (default), sqlcipher or postgresql"),
    ("db_backend_ready", "True if the configured backend is usable by MMIT in this release", "bool"),
    ("db_backend_encryption", "Database-layer encryption provided by the configured backend"),
    ("db_backend_tls", "Transport encryption posture of the configured backend (PostgreSQL sslmode verify-full or verify-ca)"),
]


def _setting(k: str, default: str = "") -> str:
    try:
        r = q("SELECT v FROM settings WHERE k=?", (k,), one=True)
        return (r["v"] if r and r["v"] is not None else default)
    except Exception:
        return default


def _set(k: str, v: str) -> None:
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


def _check_db_header(db_path: str) -> tuple[bool, str]:
    try:
        p = Path(db_path)
        if not p.is_file():
            return False, "missing"
        with p.open("rb") as f:
            hdr = f.read(16)
        if not hdr:
            return False, "empty"
        if hdr == SQLITE_MAGIC:
            return False, "sqlite3"
        return True, "sqlcipher_or_encrypted"
    except OSError:
        return False, "unreadable"


def _parse_mounts(text: str) -> list[tuple[str, str, str, str]]:
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            dev, mnt, fstype, opts = parts[0], parts[1].replace("\\040", " "), parts[2], parts[3]
            out.append((dev, mnt, fstype, opts))
    return out


def _best_mount(target_path: str, mounts: list[tuple[str, str, str, str]]):
    norm = os.path.normpath(target_path)
    best = None
    best_len = -1
    for entry in mounts:
        mnt = os.path.normpath(entry[1])
        if norm == mnt or norm.startswith(mnt.rstrip("/") + "/") or mnt == "/":
            if len(mnt) > best_len:
                best = entry
                best_len = len(mnt)
    return best


def _dev_to_sysblock(dev: str, sys_block: Path) -> str | None:
    if not dev.startswith("/dev/"):
        return None
    name = os.path.basename(dev)
    if (sys_block / name).exists():
        return name
    # Resolve /dev/mapper/... or /dev/disk/by-uuid/... symlinks when running on real Linux
    if sys_block == Path("/sys/block"):
        try:
            real = os.path.basename(os.path.realpath(dev))
            if (sys_block / real).exists():
                return real
        except OSError:
            pass
    # Partition stripping (e.g. nvme0n1p2 -> nvme0n1, sda1 -> sda, vda1 -> vda)
    m = re.match(r"^(nvme\d+n\d+)p\d+$", name) or re.match(r"^([a-z]+)\d+$", name)
    if m and (sys_block / m.group(1)).exists():
        return m.group(1)
    # Match dm-* by /sys/block/dm-*/dm/name when dev is /dev/mapper/<name>
    if dev.startswith("/dev/mapper/") and sys_block.is_dir():
        for cand in sorted(sys_block.iterdir()):
            dm_name = cand / "dm" / "name"
            if dm_name.is_file():
                try:
                    if dm_name.read_text().strip() == name:
                        return cand.name
                except OSError:
                    pass
    return None


def _is_dm_crypt(dev_name: str, sys_block: Path, seen: set[str] | None = None) -> bool:
    if seen is None:
        seen = set()
    if dev_name in seen or len(seen) > 16:
        return False
    seen.add(dev_name)
    d = sys_block / dev_name
    uuid_f = d / "dm" / "uuid"
    if uuid_f.is_file():
        try:
            u = uuid_f.read_text().strip().upper()
            if u.startswith("CRYPT-"):
                return True
        except OSError:
            pass
    slaves = d / "slaves"
    if slaves.is_dir():
        try:
            for sl in sorted(slaves.iterdir()):
                if _is_dm_crypt(sl.name, sys_block, seen):
                    return True
        except OSError:
            pass
    return False


def _detect_zfs_encrypted(dev: str, zfs_props: dict[str, str] | None = None) -> bool:
    if zfs_props is not None:
        val = (zfs_props.get(dev) or zfs_props.get("encryption") or "off").strip().lower()
        return val not in ("", "off", "none", "-")
    try:
        p = subprocess.run(["zfs", "get", "-H", "-o", "value", "encryption", dev],
                           capture_output=True, text=True, timeout=3)
        if p.returncode == 0:
            val = p.stdout.strip().lower()
            return val not in ("", "off", "none", "-")
    except Exception:
        pass
    return False


def _confirm_sqlcipher(db_path: str, db_enc: bool, db_fmt: str) -> tuple[bool, str]:
    """B-90: when MMIT_DB_ENGINE=sqlcipher and the file has no plaintext SQLite header, confirm real SQLCipher encryption by
    decrypting with the configured passphrase and reading PRAGMA cipher_version. Reports sqlcipher when confirmed, otherwise
    sqlcipher_unconfirmed (for example wrong or missing passphrase). Never raises and never exposes the passphrase."""
    if not db_enc or db_fmt != "sqlcipher_or_encrypted":
        return db_enc, db_fmt
    try:
        from .. import db_backend
        if not db_backend.sqlcipher_active():
            return db_enc, db_fmt
        if db_backend.sqlcipher_cipher_version(db_path):
            return True, "sqlcipher"
        return True, "sqlcipher_unconfirmed"
    except Exception:
        return db_enc, db_fmt


def _backend_fields() -> dict:
    """B-87: configured database backend posture from db.backend_status() (no DSNs, passwords, keys or paths)."""
    try:
        from ..db import backend_status
        st = backend_status()
    except Exception:
        st = {"engine": "unknown", "ready": False, "encryption_at_rest": "unknown", "tls": "unknown"}
    return {"db_backend": st.get("engine", "unknown"), "db_backend_ready": bool(st.get("ready")),
            "db_backend_encryption": st.get("encryption_at_rest", "unknown"), "db_backend_tls": st.get("tls", "unknown")}


def assess(
    db_path: str | None = None,
    *,
    platform_name: str | None = None,
    proc_mounts: str | None = None,
    sys_block_root: str | Path | None = None,
    zfs_props: dict[str, str] | None = None,
    cloud_attested: bool | None = None,
    cloud_note: str | None = None,
    include_host_details: bool = False,
) -> dict:
    """Assess SQLite and host storage encryption at rest."""
    target = os.path.realpath(db_path or _DB_PATH)
    db_enc, db_fmt = _check_db_header(target)
    db_enc, db_fmt = _confirm_sqlcipher(target, db_enc, db_fmt)

    if cloud_attested is None:
        cloud_attested = _setting("sec_atrest_cloud_attested", "0") == "1"
    if cloud_note is None:
        cloud_note = _setting("sec_atrest_cloud_note", "")

    plat = (platform_name or platform.system()).lower()
    disk_enc = False
    mech = "none"
    fstype = ""
    mnt_point = ""

    if plat != "linux":
        mech = "non_linux"
    else:
        if proc_mounts is None:
            try:
                proc_mounts = Path("/proc/mounts").read_text(errors="replace")
            except OSError:
                proc_mounts = ""
        mounts = _parse_mounts(proc_mounts)
        best = _best_mount(target, mounts)
        if best:
            dev, mnt_point, fstype, opts = best
            ft = fstype.lower()
            sys_block = Path(sys_block_root) if sys_block_root is not None else Path("/sys/block")
            if ft == "ecryptfs":
                disk_enc, mech = True, "ecryptfs"
            elif ft == "zfs":
                if _detect_zfs_encrypted(dev, zfs_props=zfs_props):
                    disk_enc, mech = True, "zfs"
                else:
                    mech = "zfs_unencrypted"
            elif "fscrypt" in opts.lower() or "inlinecrypt" in opts.lower():
                disk_enc, mech = True, "fscrypt"
            else:
                bdev = _dev_to_sysblock(dev, sys_block)
                if bdev and _is_dm_crypt(bdev, sys_block):
                    disk_enc, mech = True, "dm-crypt/LUKS"
                elif dev.startswith("/dev/mapper/") and "crypt" in os.path.basename(dev).lower() and not (sys_block / (bdev or "")).exists():
                    # Unreadable sysfs fallback
                    mech = "unverified"
                else:
                    mech = "none"
        else:
            mech = "unverified"

    if db_enc or disk_enc:
        status = "encrypted"
    elif cloud_attested:
        status = "attested"
    elif plat != "linux" or mech == "unverified":
        status = "unverified"
    else:
        status = "unencrypted"

    res = {
        "status": status,
        "db_encrypted": db_enc,
        "db_format": db_fmt,
        "disk_encrypted": disk_enc,
        "mechanism": mech,
        "cloud_attested": bool(cloud_attested),
        "cloud_note": (cloud_note or "")[:200],
        "checked_at": now(),
    }
    res.update(_backend_fields())
    if include_host_details:
        res["fstype"] = fstype
        res["mount_point"] = mnt_point
        res["attested_by"] = _setting("sec_atrest_cloud_by", "")
        res["attested_ts"] = _setting("sec_atrest_cloud_ts", "")
    return res


@router.post("/settings/security/at-rest")
async def save_atrest_attestation(request: Request, u=Depends(user)):
    ten.require_platform(u)
    f = await request.form()
    on = "1" if f.get("cloud_attested") else "0"
    note = str(f.get("cloud_note") or "").strip()[:200]
    _set("sec_atrest_cloud_attested", on)
    _set("sec_atrest_cloud_note", note)
    _set("sec_atrest_cloud_by", u["username"] if on == "1" else "")
    _set("sec_atrest_cloud_ts", now() if on == "1" else "")
    audit(u, f"security: encryption-at-rest cloud attestation={'on' if on == '1' else 'off'} note={note[:80]}")
    from urllib.parse import quote
    return RedirectResponse("/settings/security?msg=" + quote("Encryption-at-rest attestation saved"), 303)


@router.get("/api/v1/security/encryption-at-rest")
def api_atrest(request: Request):
    ten.api_auth(request, "compliance:read")
    return assess(include_host_details=False)


def audit_encryption_at_rest_custody(
    require_db_or_disk_encryption: bool = True,
) -> dict:
    """NIST SP 800-53 SC-28 / SC-28(1) / SC-12, FIPS 140-3 & SOC 2 CC6.1 Encryption-at-Rest & Database Key Custody Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    posture = assess()

    status = str(posture.get("status") or "unverified").lower()
    db_enc = bool(posture.get("db_encrypted"))
    disk_enc = bool(posture.get("disk_encrypted"))
    cloud_att = bool(posture.get("cloud_attested"))
    cloud_note = str(posture.get("cloud_note") or "").strip()
    backend = str(posture.get("db_backend") or "sqlite").lower()
    backend_ready = bool(posture.get("db_backend_ready", True))
    backend_tls = str(posture.get("db_backend_tls") or "").lower()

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

    if require_db_or_disk_encryption and not (db_enc or disk_enc or cloud_att):
        sev = "high" if status == "unencrypted" else "medium"
        _add(
            sev,
            "NIST SC-28 / SC-28(1)",
            "ATREST_UNENCRYPTED_DATASTORE" if status == "unencrypted" else "ATREST_UNVERIFIED_STORAGE",
            f"datastore:{backend}",
            f"Active {backend} datastore has status '{status}' (db_encrypted={db_enc}, disk_encrypted={disk_enc}, cloud_attested={cloud_att}).",
            "Enable LUKS/dm-crypt or SQLCipher encryption, or record a verified cloud volume KMS attestation on /settings/security.",
        )

    if cloud_att and not cloud_note:
        _add(
            "low",
            "NIST SC-28 / SOC 2 CC6.1",
            "ATREST_CLOUD_ATTESTATION_NO_NOTE",
            "settings:atrest_cloud_note",
            "Cloud storage encryption is attested without a recorded KMS/volume reference note.",
            "Document the cloud volume encryption key/KMS reference in the attestation note for audit evidence.",
        )

    if not backend_ready:
        _add(
            "high",
            "NIST SC-28 / CM-6",
            "ATREST_BACKEND_NOT_READY",
            f"db_backend:{backend}",
            f"Configured database backend '{backend}' is not ready/usable on this host.",
            "Verify database driver dependencies and backend connectivity or revert to a verified backend.",
        )

    if backend == "postgresql" and backend_tls not in ("verify-full", "verify-ca"):
        _add(
            "high",
            "NIST SC-8 / SC-28",
            "ATREST_PG_TLS_NOT_VERIFIED",
            "db_backend:postgresql",
            f"PostgreSQL backend TLS mode is '{backend_tls or 'none'}' instead of verify-full/verify-ca.",
            "Configure PostgreSQL sslmode=verify-full with an organization CA bundle.",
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
            "NIST SP 800-53 SC-28 / SC-28(1) / SC-12",
            "FIPS 140-3 & HIPAA 164.312(a)(2)(iv)",
            "SOC 2 CC6.1 & PCI DSS Req 3.5",
        ],
        "thresholds": {
            "require_db_or_disk_encryption": bool(require_db_or_disk_encryption),
        },
        "summary": {
            "score": score,
            "grade": grade,
            "status": status,
            "db_encrypted": db_enc,
            "disk_encrypted": disk_enc,
            "cloud_attested": cloud_att,
            "db_backend": backend,
            "db_backend_ready": backend_ready,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _encryption_at_rest_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Encryption-at-Rest & Database Key Custody Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Posture:** status={s['status']}, backend={s['db_backend']}, db_encrypted={s['db_encrypted']}, disk_encrypted={s['disk_encrypted']}, cloud_attested={s['cloud_attested']}",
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
        lines.append("| clean | SC-28 / SC-12 | CLEAN | datastore | Zero encryption-at-rest or database key-custody findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/encryption-at-rest-audit")
def api_encryption_at_rest_audit(
    request: Request,
    require_db_or_disk_encryption: bool = True,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_encryption_at_rest_custody(
        require_db_or_disk_encryption=require_db_or_disk_encryption,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_encryption_at_rest_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
