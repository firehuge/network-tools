"""`acr update`: signed, operator-started upgrades with backup, health check and automatic rollback.

Nothing here runs on its own. The optional GUI notice (ACR_UPDATE_CHECK=true, off by default) only *reads* the public
GitHub releases API and caches the answer. It never downloads or installs anything.

Release layout (one GitHub release per version, tag `acr-v<semver>` in the public network-tools repo):
  release.json                 {"name": "auto-certificate-renewal", "version": "0.3.0-beta.1", ...}
  SHA256SUMS                   `sha256sum` format, lists every asset including release.json
  SHA256SUMS.sig               base64 Ed25519 signature over the exact bytes of SHA256SUMS
  *_all.deb  *.noarch.rpm  *-x64.msi  acr-src-<ver>.tar.gz   (and SHA256SUMS.asc, a GPG signature for humans)

Trust: the signature must verify against a key in PINNED_KEYS (compiled in), or in ACR_UPDATE_PUBKEYS_FILE
(admin-controlled, one base64 key per line, for sites that build their own releases). Keys are never taken from a release.
SHA256SUMS.sig may hold several signatures, one base64 line each (used while rotating keys: old + new). Any key in
REVOKED_KEYS is refused everywhere, even if a pubkeys file lists it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import version

PACKAGE = "auto-certificate-renewal"
# Pinned release-signing keys (Ed25519, raw public key, base64). Rotation (docs/UPDATING.md): add the new key here in a
# release signed by the old key (and, for overlap, by both), then drop the old key one release later.
PINNED_KEYS = {
    "acr-release-2026-1": "Uj27CC7nY8PXF0kLWoZ8dgoT+jPvUE6ljZG9wpWxMqc=",
}
# Keys that must never verify again (compromised or retired). The beta lab key signed only pre-publication lab builds.
REVOKED_KEYS = {
    "acr-release-2026-lab": "py8X/LJ9ZqOncADKbRoMp3pUx9HoxWgbdV68s7hZ6sU=",
}
DEFAULT_REPO = "firehuge/network-tools"
TAG_PREFIX = "acr-v"
KINDS = ("deb", "rpm", "msi", "source", "container")


class UpdateError(Exception):
    pass


# ---------- versions ----------
_SEMVER = re.compile(r"^(?:acr-)?v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse_version(v: str):
    m = _SEMVER.match(v.strip())
    if not m:
        raise UpdateError(f"not a semantic version: {v!r}")
    pre = m.group(4)
    # semver precedence: a release sorts after its pre-releases; numeric identifiers compare numerically
    pre_key = (1,) if pre is None else (0,) + tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_key)


def is_prerelease(v: str) -> bool:
    return parse_version(v)[3] != (1,)


def newer(a: str, b: str) -> bool:
    """True if version a is newer than version b."""
    return parse_version(a) > parse_version(b)


# ---------- signatures ----------
def trusted_keys() -> dict[str, bytes]:
    keys = {k: base64.b64decode(v) for k, v in PINNED_KEYS.items()}
    f = os.environ.get("ACR_UPDATE_PUBKEYS_FILE", "")
    if f:
        for i, line in enumerate(open(f, encoding="utf-8")):
            line = line.split("#", 1)[0].strip()
            if line:
                keys[f"file:{i + 1}"] = base64.b64decode(line)
    revoked = {base64.b64decode(v) for v in REVOKED_KEYS.values()}
    return {k: v for k, v in keys.items() if v not in revoked}


def verify_sums(sums: bytes, sig: bytes, keys: dict[str, bytes] | None = None) -> str:
    """Return the id of the key that signed SHA256SUMS, or raise UpdateError."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        sigs = [base64.b64decode(l, validate=True) for l in sig.decode("ascii").split() if l]
    except Exception as e:
        raise UpdateError("SHA256SUMS.sig is not base64") from e
    if not sigs:
        raise UpdateError("SHA256SUMS.sig is empty")
    for kid, pub in (keys if keys is not None else trusted_keys()).items():
        for raw in sigs:
            try:
                Ed25519PublicKey.from_public_bytes(pub).verify(raw, sums)
                return kid
            except InvalidSignature:
                continue
    raise UpdateError("SHA256SUMS signature does not verify against any pinned release key: refusing to update")


def parse_sums(sums: bytes) -> dict[str, str]:
    out = {}
    for line in sums.decode().splitlines():
        m = re.match(r"^([0-9a-f]{64})\s+\*?(\S+)$", line.strip())
        if m:
            out[os.path.basename(m.group(2))] = m.group(1)
    if not out:
        raise UpdateError("SHA256SUMS lists no files")
    return out


def sha256_file(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pick_asset(names, kind: str) -> str:
    rules = {"deb": lambda n: n.endswith("_all.deb"), "rpm": lambda n: n.endswith(".noarch.rpm"),
             "msi": lambda n: n.endswith("-x64.msi"), "source": lambda n: n.startswith("acr-src-") and n.endswith(".tar.gz")}
    if kind not in rules:
        raise UpdateError(f"no package for install kind {kind!r}")
    hits = sorted(n for n in names if n.startswith((PACKAGE, "acr-src-")) and rules[kind](n))
    if len(hits) != 1:
        raise UpdateError(f"release has {len(hits)} {kind} artifacts (need exactly 1)")
    return hits[0]


# ---------- release sources ----------
def _http_get(url: str, accept="application/octet-stream") -> bytes:
    import httpx  # honours HTTPS_PROXY / NO_PROXY (trust_env)
    headers = {"Accept": accept, "User-Agent": f"acr/{version.VERSION}"}
    with httpx.Client(timeout=60, follow_redirects=True) as c:
        r = c.get(url, headers=headers)
        r.raise_for_status()
        return r.content


def list_releases(repo=None, http_get=_http_get) -> list[dict]:
    repo = repo or os.environ.get("ACR_UPDATE_REPO", DEFAULT_REPO)
    data = json.loads(http_get(f"https://api.github.com/repos/{repo}/releases?per_page=50", "application/vnd.github+json"))
    out = []
    for r in data:
        tag = r.get("tag_name", "")
        if r.get("draft") or not tag.startswith(TAG_PREFIX):
            continue
        try:
            parse_version(tag)
        except UpdateError:
            continue
        out.append({"version": tag[len(TAG_PREFIX):], "tag": tag, "url": r.get("html_url", ""),
                    "assets": {a["name"]: a["browser_download_url"] for a in r.get("assets", [])}})
    return sorted(out, key=lambda r: parse_version(r["version"]), reverse=True)


def latest(releases, current: str, pin: str | None = None) -> dict | None:
    if pin:
        for r in releases:
            if parse_version(r["version"]) == parse_version(pin):
                return r
        raise UpdateError(f"release {pin} not found")
    allow_pre = is_prerelease(current) or os.environ.get("ACR_UPDATE_PRERELEASE", "false").lower() == "true"
    for r in releases:
        if allow_pre or not is_prerelease(r["version"]):
            return r
    return None


# ---------- install kind ----------
def detect_kind(run=subprocess.run) -> str:
    forced = os.environ.get("ACR_INSTALL_KIND", "")
    if forced:
        return forced
    if os.path.exists("/.dockerenv") or os.environ.get("container"):
        return "container"
    if os.name == "nt":
        return "msi"
    for kind, cmd in (("deb", ["dpkg-query", "-W", PACKAGE]), ("rpm", ["rpm", "-q", PACKAGE])):
        try:
            if run(cmd, capture_output=True, text=True, timeout=30).returncode == 0:
                return kind
        except (OSError, subprocess.SubprocessError):
            pass
    return "source"


# ---------- the updater ----------
@dataclass
class Fetched:
    dir: Path
    version: str
    artifact: Path
    key_id: str


@dataclass
class Updater:
    cfg: object
    kind: str
    log: callable = print
    run: callable = subprocess.run
    http_get: callable = _http_get
    health: callable = None          # health(expected_version) -> bool
    sleep: callable = time.sleep
    keys: dict | None = None
    prefix: str = field(default_factory=lambda: os.environ.get("ACR_PREFIX", "/opt/acr"))

    # -- fetch + verify --
    def fetch_release(self, rel: dict, into: Path) -> Fetched:
        for name in ("SHA256SUMS", "SHA256SUMS.sig", "release.json"):
            if name not in rel["assets"]:
                raise UpdateError(f"release {rel['version']} has no {name}")
        into.mkdir(parents=True, exist_ok=True)
        for name in ("SHA256SUMS", "SHA256SUMS.sig", "release.json"):
            (into / name).write_bytes(self.http_get(rel["assets"][name]))
        sums = parse_sums((into / "SHA256SUMS").read_bytes())
        art = pick_asset(sums, self.kind)
        if art not in rel["assets"]:
            raise UpdateError(f"{art} is listed in SHA256SUMS but not attached to the release")
        (into / art).write_bytes(self.http_get(rel["assets"][art]))
        return self.verify_dir(into)

    def verify_dir(self, d: Path) -> Fetched:
        d = Path(d)
        for name in ("SHA256SUMS", "SHA256SUMS.sig", "release.json"):
            if not (d / name).is_file():
                raise UpdateError(f"{d} has no {name}")
        sums_b = (d / "SHA256SUMS").read_bytes()
        kid = verify_sums(sums_b, (d / "SHA256SUMS.sig").read_bytes(), self.keys)
        sums = parse_sums(sums_b)
        art = pick_asset(sums, self.kind)
        for name in ("release.json", art):
            if not (d / name).is_file():
                raise UpdateError(f"{name} missing from {d}")
            if sha256_file(d / name) != sums[name]:
                raise UpdateError(f"{name}: SHA-256 does not match the signed SHA256SUMS (corrupt or tampered)")
        meta = json.loads((d / "release.json").read_text())
        if meta.get("name") != PACKAGE:
            raise UpdateError("release.json is not an auto-certificate-renewal release")
        parse_version(meta["version"])
        self.log(f"update: signature OK (key {kid}); {art} SHA-256 OK; release {meta['version']}")
        return Fetched(d, meta["version"], d / art, kid)

    # -- backup --
    def snapshot(self, to: Path) -> dict:
        """Consistent copy of the DB (SQLite backup API) and the vault key file, mode 0600 in a 0700 dir."""
        data = Path(getattr(self.cfg, "data_dir", os.environ.get("ACR_DATA_DIR", "./data")))
        db_path = Path(getattr(self.cfg, "db_path", data / "acr.db"))
        to.mkdir(parents=True, exist_ok=True)
        os.chmod(to, 0o700)
        out = {"dir": str(to)}
        if db_path.exists():
            src, dst = sqlite3.connect(str(db_path)), sqlite3.connect(str(to / "acr.db"))
            with dst:
                src.backup(dst)
            src.close(); dst.close()
            os.chmod(to / "acr.db", 0o600)
            out["db"] = str(to / "acr.db")
        key = os.environ.get("ACR_MASTER_KEY_FILE") or str(data / "master.key")
        if os.path.isfile(key):
            shutil.copy2(key, to / "master.key"); os.chmod(to / "master.key", 0o600)
            out["key"] = str(to / "master.key")
        rec = os.environ.get("ACR_BACKUP_RECIPIENT", "")
        if rec:  # also an encrypted, off-host-ready backup when configured
            from . import backup as bk
            out["encrypted"] = bk.backup(self.cfg, open(rec).read() if os.path.exists(rec) else rec, str(to), keep=100)
        self.log(f"update: backup in {to} ({', '.join(k for k in out if k != 'dir')})")
        return out

    def restore_snapshot(self, snap: dict):
        data = Path(getattr(self.cfg, "data_dir", os.environ.get("ACR_DATA_DIR", "./data")))
        db_path = Path(getattr(self.cfg, "db_path", data / "acr.db"))
        if snap.get("db"):
            tmp = db_path.with_suffix(".restore")
            shutil.copy2(snap["db"], tmp); _same_owner(tmp, db_path); os.replace(tmp, db_path)
            for side in ("-wal", "-shm"):
                Path(str(db_path) + side).unlink(missing_ok=True)
        if snap.get("key"):
            dst = Path(os.environ.get("ACR_MASTER_KEY_FILE") or str(data / "master.key"))
            tmp = dst.with_suffix(".restore"); shutil.copy2(snap["key"], tmp); _same_owner(tmp, dst); os.replace(tmp, dst)
        self.log("update: database and vault key restored from the pre-update backup")

    # -- install / service --
    def _sh(self, cmd, what, timeout=900):
        self.log(f"update: {what}: {' '.join(map(str, cmd))[:200]}")
        r = self.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            raise UpdateError(f"{what} failed (rc {r.returncode}): {(r.stderr or r.stdout or '')[-600:]}")
        return r

    def install(self, art: Path):
        if self.kind == "deb":
            self._sh(["apt-get", "install", "-y", "--allow-downgrades", str(art)], "install .deb")
        elif self.kind == "rpm":
            self._sh(["dnf", "install", "-y", "--allowerasing", str(art)], "install .rpm")
        elif self.kind == "msi":
            self._sh(["msiexec", "/i", str(art), "/qn", "/norestart"], "install MSI")
            ps1 = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Auto-Certificate-Renewal" / "deploy" / "windows" / "install.ps1"
            self._sh(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1)], "install.ps1")
        elif self.kind == "source":
            work = Path(tempfile.mkdtemp(prefix="acr-src-"))
            with tarfile.open(art) as t:
                t.extractall(work, filter="data")
            roots = [p for p in work.iterdir() if p.is_dir()]
            root = roots[0] if len(roots) == 1 and (roots[0] / "deploy").exists() else work
            self._sh([str(root / "deploy" / "linux" / "install.sh")] + os.environ.get("ACR_INSTALL_ARGS", "").split(), "install.sh")
        else:
            raise UpdateError(f"cannot install for kind {self.kind}")

    def acr_cmd(self):
        w = Path(self.prefix) / "acr"
        return [str(w)] if w.exists() and os.name != "nt" else [sys.executable, "-m", "app.cli"]

    def migrate(self):
        self._sh(self.acr_cmd() + ["migrate"], "migrate")

    def restart(self):
        custom = os.environ.get("ACR_UPDATE_RESTART_CMD", "")
        if custom:  # hosts without systemd/Task Scheduler (or a supervisor of your own)
            self._sh(["sh", "-c", custom], "restart (ACR_UPDATE_RESTART_CMD)")
        elif os.name == "nt":
            self._sh(["powershell", "-NoProfile", "-Command", "Stop-ScheduledTask 'Auto-Certificate-Renewal'; Start-ScheduledTask 'Auto-Certificate-Renewal'"], "restart task")
        elif shutil.which("systemctl") and Path("/run/systemd/system").exists() and os.environ.get("ACR_UPDATE_NO_RESTART") != "1":
            self._sh(["systemctl", "restart", "acr.service"], "restart service")
        else:
            self.log("update: no systemd: restart ACR yourself")

    def healthy(self, expected: str, timeout=120) -> bool:
        check = self.health or _local_health
        deadline = time.time() + timeout
        while True:
            try:
                if check(expected):
                    return True
            except Exception:
                pass
            if time.time() >= deadline:
                return False
            self.sleep(3)

    # -- the whole flow --
    def apply(self, new: Fetched, current: str, rollback: Fetched | None, workdir: Path, allow_downgrade=False,
              health_timeout=120) -> dict:
        if self.kind == "container":
            raise UpdateError("container install: update the image tag instead (see docs/UPDATING.md); run `acr backup` first")
        if not allow_downgrade and not newer(new.version, current):
            raise UpdateError(f"{new.version} is not newer than the installed {current} (use --allow-downgrade)")
        snap = self.snapshot(workdir / "backup")
        steps = []
        try:
            self.install(new.artifact); steps.append("installed")
            self.migrate(); steps.append("migrated")
            self.restart(); steps.append("restarted")
            if not self.healthy(new.version, health_timeout):
                raise UpdateError(f"health check failed: /healthz did not report {new.version}")
            self.log(f"update: {current} -> {new.version} OK")
            return {"status": "updated", "from": current, "to": new.version, "backup": snap["dir"], "steps": steps}
        except Exception as e:
            self.log(f"update: FAILED after {steps or ['nothing']}: {e}; rolling back")
            rb = self._rollback(snap, rollback, current, health_timeout)
            return {"status": "rolled back" if rb["ok"] else "rollback incomplete", "from": current, "to": new.version,
                    "error": str(e), "backup": snap["dir"], "steps": steps, "rollback": rb}

    def _rollback(self, snap, rollback: Fetched | None, current: str, health_timeout) -> dict:
        rb = {"ok": False, "steps": []}
        try:
            if rollback is not None:
                self.install(rollback.artifact); rb["steps"].append(f"reinstalled {rollback.version}")
            else:
                rb["steps"].append("no previous package available: code NOT reinstalled")
            self.restore_snapshot(snap); rb["steps"].append("database + vault key restored")
            self.restart(); rb["steps"].append("restarted")
            rb["ok"] = rollback is not None and self.healthy(current, health_timeout)
            rb["steps"].append("healthy" if rb["ok"] else "NOT healthy: restore by hand from " + snap["dir"])
        except Exception as e:
            rb["steps"].append(f"rollback error: {e}")
        return rb


def _same_owner(path: Path, like: Path):
    """Keep the service user's ownership when root restores a file (otherwise the DB becomes unwritable for acr)."""
    try:
        st = like.stat()
        os.chmod(path, st.st_mode & 0o777)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(path, st.st_uid, st.st_gid)
    except FileNotFoundError:
        pass


def _local_health(expected: str) -> bool:
    import httpx
    port = os.environ.get("ACR_PORT", "8443")
    scheme = "https" if os.environ.get("ACR_TLS_CERT") else "http"
    r = httpx.get(f"{scheme}://127.0.0.1:{port}/healthz", verify=False, timeout=5, trust_env=False)
    return r.status_code == 200 and r.json().get("version") == expected


# ---------- optional GUI notice (off by default) ----------
def notice_enabled() -> bool:
    return os.environ.get("ACR_UPDATE_CHECK", "false").lower() == "true"


def _cache_path(cfg) -> Path:
    return Path(getattr(cfg, "data_dir", os.environ.get("ACR_DATA_DIR", "./data"))) / "update-check.json"


def check_for_notice(cfg, http_get=_http_get, now=None) -> dict | None:
    """At most once a day: ask the public releases API whether a newer version exists; cache the answer."""
    if not notice_enabled():
        return None
    now = now or time.time()
    p = _cache_path(cfg)
    try:
        c = json.loads(p.read_text())
        if now - c.get("checked", 0) < 86400:
            return c
    except (OSError, ValueError):
        pass
    try:
        rel = latest(list_releases(http_get=http_get), version.VERSION)
        c = {"checked": now, "current": version.VERSION, "latest": rel and rel["version"], "url": rel and rel["url"],
             "available": bool(rel and newer(rel["version"], version.VERSION))}
    except Exception as e:
        c = {"checked": now, "current": version.VERSION, "error": type(e).__name__, "available": False}
    try:
        p.write_text(json.dumps(c))
    except OSError:
        pass
    return c


def cached_notice(cfg) -> dict | None:
    if not notice_enabled():
        return None
    try:
        c = json.loads(_cache_path(cfg).read_text())
        return c if c.get("available") and c.get("current") == version.VERSION else None
    except (OSError, ValueError):
        return None
