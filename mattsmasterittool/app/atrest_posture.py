"""Read-only encryption-at-rest posture: application secret fields, database (SQLCipher) and host volume (dm-crypt/LUKS).

Pure Python, read-only, no subprocess and no elevated privileges. Linux host-volume detection reads /proc/self/mountinfo
(falling back to /proc/mounts) and /sys/dev/block + /sys/block (dm UUIDs and device-mapper slaves). Non-Linux hosts,
containers without visible sysfs, and unreadable mounts degrade to "unknown" instead of raising.

Only the mount point, filesystem type and device-mapper type are reported; block-device names, serials, UUIDs and
database paths are never included. Surfaced on /compliance/crypto-inventory (UI, CSV and JSON exports) and in
GET /api/v1/compliance/crypto-inventory as the additive "at_rest_posture" object. See docs/ENCRYPTION-AT-REST.md."""
from __future__ import annotations

import os
import platform
import re
from pathlib import Path

HOST_STATUSES = ("luks2", "luks1", "dm-crypt", "not_detected", "unknown")
_PSEUDO_FS = {"overlay", "tmpfs", "ramfs", "aufs", "squashfs", "nfs", "nfs4", "cifs", "fuse", "fuse.sshfs", "9p", "virtiofs"}


def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def parse_mountinfo(text: str) -> list[dict]:
    """Parse /proc/self/mountinfo lines into dicts (maj_min, mountpoint, fstype, source)."""
    out = []
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lf, rf = left.split(), right.split()
        if len(lf) < 5 or len(rf) < 2:
            continue
        out.append({"maj_min": lf[2], "mountpoint": _unescape(lf[4]), "fstype": rf[0], "source": _unescape(rf[1])})
    return out


def parse_mounts(text: str) -> list[dict]:
    """Parse /proc/mounts lines (no major:minor available)."""
    out = []
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 3:
            out.append({"maj_min": "", "mountpoint": _unescape(p[1]), "fstype": p[2], "source": _unescape(p[0])})
    return out


def _best_mount(target: str, mounts: list[dict]) -> dict | None:
    norm = os.path.normpath(target)
    best, best_len = None, -1
    for m in mounts:
        mnt = os.path.normpath(m["mountpoint"])
        if norm == mnt or norm.startswith(mnt.rstrip("/") + "/") or mnt == "/":
            if len(mnt) > best_len:
                best, best_len = m, len(mnt)
    return best


def _read(p: Path) -> str | None:
    try:
        return p.read_text(errors="replace").strip()
    except OSError:
        return None


def _classify_uuid(u: str | None) -> str | None:
    if not u:
        return None
    up = u.strip().upper()
    if up.startswith("CRYPT-LUKS2-"):
        return "luks2"
    if up.startswith("CRYPT-LUKS1-"):
        return "luks1"
    if up.startswith("CRYPT-"):
        return "dm-crypt"
    return None


def _dm_type(dev_dir: Path, sys_block: Path, seen: set[str], depth: int = 0) -> tuple[str | None, bool]:
    """Return (crypt type or None, saw_device_mapper) walking device-mapper slaves (e.g. LVM on LUKS) and partitions."""
    real = Path(os.path.realpath(dev_dir))
    key = str(real)
    if key in seen or depth > 16:
        return None, False
    seen.add(key)
    saw_dm = (real / "dm").is_dir()
    kind = _classify_uuid(_read(real / "dm" / "uuid"))
    if kind:
        return kind, True
    slaves = real / "slaves"
    if slaves.is_dir():
        try:
            names = sorted(os.listdir(slaves))
        except OSError:
            names = []
        for n in names:
            k, dm = _dm_type(slaves / n, sys_block, seen, depth + 1)
            saw_dm = saw_dm or dm
            if k:
                return k, True
    # A partition of a dm-crypt device (rare: LUKS formatted, partition table inside) -> check the parent disk.
    if (real / "partition").is_file():
        k, dm = _dm_type(real.parent, sys_block, seen, depth + 1)
        if k:
            return k, True
    return None, saw_dm


def _resolve_dev(entry: dict, sys_root: Path) -> Path | None:
    mm = entry.get("maj_min") or ""
    if re.fullmatch(r"\d+:\d+", mm) and mm != "0:0":
        cand = sys_root / "dev" / "block" / mm
        if cand.exists():
            return cand
    src = entry.get("source") or ""
    if src.startswith("/dev/"):
        name = os.path.basename(src)
        if (sys_root / "block" / name).exists():
            return sys_root / "block" / name
        # /dev/mapper/<name>: match /sys/block/dm-*/dm/name
        blk = sys_root / "block"
        if src.startswith("/dev/mapper/") and blk.is_dir():
            try:
                for cand in sorted(blk.iterdir()):
                    if _read(cand / "dm" / "name") == name:
                        return cand
            except OSError:
                pass
    return None


def host_volume_posture(
    target_path: str | None = None,
    *,
    platform_name: str | None = None,
    mountinfo: str | None = None,
    proc_mounts: str | None = None,
    sys_root: str | Path | None = None,
    crypttab: str | Path | None = None,
) -> dict:
    """Detect dm-crypt/LUKS under the filesystem holding *target_path* (default: MMIT's database directory)."""
    if target_path is None:
        from .db import DB_PATH
        target_path = os.path.dirname(os.path.realpath(DB_PATH)) or "/"
    target_path = os.path.realpath(target_path)
    plat = (platform_name or platform.system()).lower()
    ct_path = Path(crypttab) if crypttab is not None else Path("/etc/crypttab")
    res = {"status": "unknown", "encrypted": None, "mountpoint": None, "fstype": None, "dm_type": None,
           "crypttab_present": False, "detail": ""}
    if plat != "linux":
        res["detail"] = "Host volume encryption can only be detected from Linux procfs/sysfs"
        return res
    try:
        res["crypttab_present"] = ct_path.is_file()
    except OSError:
        res["crypttab_present"] = False

    mounts: list[dict] = []
    if mountinfo is None and proc_mounts is None:
        try:
            mountinfo = Path("/proc/self/mountinfo").read_text(errors="replace")
        except OSError:
            mountinfo = None
        if mountinfo is None:
            try:
                proc_mounts = Path("/proc/mounts").read_text(errors="replace")
            except OSError:
                proc_mounts = ""
    if mountinfo:
        mounts = parse_mountinfo(mountinfo)
    if not mounts and proc_mounts:
        mounts = parse_mounts(proc_mounts)
    best = _best_mount(target_path, mounts) if mounts else None
    if not best:
        res["detail"] = "Mount table unavailable or no mount matched the data directory"
        return res
    res["mountpoint"] = best["mountpoint"]
    res["fstype"] = best["fstype"]

    sysr = Path(sys_root) if sys_root is not None else Path("/sys")
    if not (sysr / "block").is_dir() and not (sysr / "dev" / "block").is_dir():
        res["detail"] = "sysfs block information is not visible (container or restricted sysfs)"
        return res
    dev = _resolve_dev(best, sysr)
    if dev is None:
        if best["fstype"].lower() in _PSEUDO_FS or not (best.get("source") or "").startswith("/dev/"):
            res.update(status="not_detected", encrypted=False, dm_type="none",
                       detail="Data directory is on a filesystem without a host block device visible to this process")
        else:
            res["detail"] = "Backing block device could not be resolved in sysfs"
        return res
    kind, saw_dm = _dm_type(dev, sysr / "block", set())
    if kind:
        res.update(status=kind, encrypted=True, dm_type=kind,
                   detail={"luks2": "LUKS2 dm-crypt volume detected", "luks1": "LUKS1 dm-crypt volume detected",
                           "dm-crypt": "Plain dm-crypt volume detected"}[kind])
    else:
        res.update(status="not_detected", encrypted=False, dm_type="device-mapper (not dm-crypt)" if saw_dm else "none",
                   detail="No dm-crypt/LUKS mapping found under the data directory mount (cloud or hypervisor volume encryption is not visible inside the guest)")
    return res


def database_posture(connection=None) -> dict:
    """Run PRAGMA cipher_version on the active database connection. Standard SQLite returns no rows."""
    out = {"sqlcipher_active": False, "cipher_version": None, "engine": "sqlite3"}
    c = connection
    try:
        if c is None:
            from . import db
            c = db.conn()
        row = c.execute("PRAGMA cipher_version").fetchone()
        ver = None
        if row is not None:
            try:
                ver = row[0]
            except (IndexError, KeyError, TypeError):
                ver = None
        ver = str(ver).strip() if ver is not None else ""
        if ver:
            out.update(sqlcipher_active=True, cipher_version=ver[:80], engine="sqlcipher")
    except Exception:
        # sqlite3.OperationalError on builds that reject the pragma, SQLCipher driver errors, PostgreSQL preparation mode.
        try:
            from . import db_backend
            if db_backend.sqlcipher_active() and connection is None:
                out["engine"] = "sqlcipher"
        except Exception:
            pass
    return out


def field_secrets_posture() -> dict:
    """Application-level encrypted columns (app.keyvault) and self-backup encryption format."""
    fmt = "unknown"
    try:
        from . import keyvault
        fmt = keyvault.write_format()
    except Exception:
        pass
    bkc = "unknown"
    try:
        from . import fips
        bkc = fips._bkc()
    except Exception:
        pass
    return {
        "encrypted": fmt in ("aesgcm", "fernet"),
        "vault_format": fmt,
        "cipher": "AES-256-GCM (mmit2)" if fmt == "aesgcm" else ("Fernet (AES-128-CBC + HMAC-SHA256)" if fmt == "fernet" else "unknown"),
        "backup_format": "MMITBK2 (PBKDF2-HMAC-SHA256 + AES-256-GCM)" if bkc == "aesgcm" else ("MMITBK1 (scrypt + Fernet, legacy)" if bkc != "unknown" else "unknown"),
    }


def at_rest_posture(**host_kw) -> dict:
    """Three-layer at-rest picture: field-level secret encryption, database encryption, host volume encryption."""
    fields = field_secrets_posture()
    dbp = database_posture()
    host = host_volume_posture(**host_kw)
    layers = sum([bool(fields["encrypted"]), bool(dbp["sqlcipher_active"]), host["encrypted"] is True])
    return {
        "field_secrets": fields,
        "database": dbp,
        "host_volume": host,
        "layers_encrypted": layers,
        "layers_total": 3,
        "summary": f"{layers} of 3 at-rest layers detected as encrypted (application secret fields, database, host volume)",
    }


def inventory_rows(posture: dict) -> list[dict]:
    """At-rest layers as crypto-inventory table rows (same columns as the algorithm inventory)."""
    f, d, h = posture["field_secrets"], posture["database"], posture["host_volume"]
    host_status = {
        "luks2": "Encrypted (LUKS2)", "luks1": "Encrypted (LUKS1)", "dm-crypt": "Encrypted (plain dm-crypt)",
        "not_detected": "Not detected", "unknown": "Unknown (not detectable from this host)",
    }.get(h["status"], h["status"])
    where = ", ".join(x for x in [f"mount {h['mountpoint']}" if h.get("mountpoint") else "", f"fstype {h['fstype']}" if h.get("fstype") else ""] if x)
    return [
        {
            "subsystem": "At rest: application secret fields (vault, SSO, webhook, cloud, PSK)",
            "algorithm": f["cipher"],
            "key_size": "256-bit key" if f["vault_format"] == "aesgcm" else "128-bit AES + 128-bit HMAC",
            "standard": "NIST SP 800-38D" if f["vault_format"] == "aesgcm" else "FIPS 197 / FIPS 198-1",
            "fips_approved": "Yes",
            "runtime_status": f"Active; self-backup {f['backup_format']}",
            "module": "app/keyvault.py, app/p4/selfbackup.py",
        },
        {
            "subsystem": "At rest: database file (SQLCipher)",
            "algorithm": f"SQLCipher {d['cipher_version']}" if d["sqlcipher_active"] else "None (standard SQLite)",
            "key_size": "256-bit key" if d["sqlcipher_active"] else "n/a",
            "standard": "Optional SQLCipher page encryption" if d["sqlcipher_active"] else "Not applicable",
            "fips_approved": "Yes" if d["sqlcipher_active"] else "Non-security",
            "runtime_status": "Active (PRAGMA cipher_version reported)" if d["sqlcipher_active"] else "Inactive (standard SQLite; rely on host volume encryption)",
            "module": "app/db_backend.py",
        },
        {
            "subsystem": "At rest: host volume (dm-crypt / LUKS)",
            "algorithm": {"luks2": "LUKS2 (dm-crypt)", "luks1": "LUKS1 (dm-crypt)", "dm-crypt": "dm-crypt"}.get(h["status"], "Not detected"),
            "key_size": "Volume key (operator managed)" if h["encrypted"] else "n/a",
            "standard": "Host operating system volume encryption",
            "fips_approved": "Yes" if h["encrypted"] else "Non-security",
            "runtime_status": host_status + (f" ({where})" if where else ""),
            "module": "app/atrest_posture.py",
        },
    ]
