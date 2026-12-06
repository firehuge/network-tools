"""`acr update`: signed, operator-started upgrades with backup, health check and automatic rollback.

Nothing here runs on its own: no background or scheduled checks, no telemetry. The GUI "Check for updates" button
(About page, admins) and `acr update` only reach GitHub when a person asks. The release lookup, signature and checksum
code is the shared app/toolupdate.py module (the same file in PAAT and the other app tools).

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

from . import toolupdate as T, version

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
KINDS = ("deb", "rpm", "msi", "source", "checkout", "container")
# "checkout": a git/source tree run in place by its own systemd unit (code and venv owned by the service user, e.g. a
# lab box). Only the GUI install helper uses it (app/install_helper.py); it is never auto-detected.


UpdateError = T.UpdateError  # one exception type for the shared module and ACR's installer
ASSETS = {"deb": r"auto-certificate-renewal_[0-9][^/]*_all\.deb", "rpm": r"auto-certificate-renewal-[0-9][^/]*\.noarch\.rpm",
          "msi": r"auto-certificate-renewal-[0-9][^/]*-x64\.msi", "source": r"acr-src-[0-9][^/]*\.tar\.gz"}
ASSETS["checkout"] = ASSETS["source"]  # a checkout is updated from the source tarball
# CN=Auto-Certificate-Renewal release signing (self-signed), O=network-tools; valid to 2029-11-29 (packaging/keys/acr-release-codesign.crt)
CODESIGN_SHA256 = ("898500BC7CD20DF50BD600964A21783F64A31C64461AF408B5A877AC1DCCB3DF",)


def spec(repo: str = "", current: str | None = None) -> T.ToolSpec:
    """ACR's settings for the shared click-to-update module (app/toolupdate.py)."""
    upd = "acr update"
    return T.ToolSpec(
        name=PACKAGE, display="Auto-Certificate-Renewal", tag_prefix=TAG_PREFIX,
        current=current or version.VERSION, env="ACR", latest_url=version.LATEST_URL, cli=upd, assets=ASSETS,
        pinned_keys=PINNED_KEYS, revoked_keys=REVOKED_KEYS, codesign_sha256=CODESIGN_SHA256, repo=repo,
        steps={k: [f"sudo {upd} --version {{version}}   (re-verifies; backup, install, migrate, health check, automatic rollback)",
                   f"offline: sudo {upd} --from \"{{dir}}\" --rollback-from <folder with the installed release>"]
               for k in ("deb", "rpm", "source", "checkout")} | {
            "msi": [f"{upd} --version {{version}}   (elevated prompt; same checks, backup and rollback)",
                    f"offline: {upd} --from \"{{dir}}\" --rollback-from <folder with the installed release>"],
            "container": ["acr backup, then pull or load the new image tag and recreate the container (docs/UPDATING.md)"]})


# ---------- versions, signatures, checksums: the shared module ----------
parse_version = T.parse_version
is_prerelease = T.is_prerelease
newer = T.newer
parse_sums = T.parse_sums
sha256_file = T.sha256_file


def trusted_keys() -> dict[str, bytes]:
    return T.trusted_keys(spec())


def verify_sums(sums: bytes, sig: bytes, keys: dict[str, bytes] | None = None) -> str:
    """Return the id of the key that signed SHA256SUMS, or raise UpdateError."""
    return T.verify_sums(sums, sig, keys if keys is not None else trusted_keys())


def pick_asset(names, kind: str) -> str:
    if kind not in ASSETS:
        raise UpdateError(f"no package for install kind {kind!r}")
    return T.pick_asset(spec(), names, kind)


# ---------- release sources ----------
def _http_get(url: str, accept="application/octet-stream", sink=None) -> bytes:
    # urllib via the shared module: ACR_UPDATE_PROXY, else HTTPS_PROXY / NO_PROXY; HTTPS only; offline -> OfflineError
    return T.make_http_get(spec(), timeout=60)(url, accept, sink)


def list_releases(repo=None, http_get=_http_get) -> list[dict]:
    rels = T.list_releases(spec(repo or ""), http_get)
    return [{**r, "assets": {n: a["url"] for n, a in r["assets"].items()}} for r in rels]


def latest(releases, current: str, pin: str | None = None) -> dict | None:
    pre = T.include_pre(spec(current=current))
    return T.pick_latest(releases, pre, pin)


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
        if art.lower().endswith(".msi"):
            self.log(f"update: {T.authenticode_check(spec(), d / art, self.run)}")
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
            _check_owned_regular(db_path)
            src, dst = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True), sqlite3.connect(str(to / "acr.db"))
            with dst:
                src.backup(dst)
            src.close(); dst.close()
            for side in ("-wal", "-shm"):  # root opening the DB must not leave files the service cannot write
                _same_owner_link(Path(str(db_path) + side), db_path)
            os.chmod(to / "acr.db", 0o600)
            out["db"] = str(to / "acr.db")
        key = os.environ.get("ACR_MASTER_KEY_FILE") or str(data / "master.key")
        if os.path.isfile(key):
            _check_owned_regular(Path(key))
            shutil.copy2(key, to / "master.key", follow_symlinks=False); os.chmod(to / "master.key", 0o600)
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
        if os.environ.get("ACR_SERVICE_USER") and hasattr(os, "geteuid") and os.geteuid() == 0:
            # GUI install helper: write into the service user's data dir AS that user (root never follows its symlinks)
            dst_key = os.environ.get("ACR_MASTER_KEY_FILE") or str(data / "master.key")
            script = 'set -e; umask 077; t="$1.restore.$$"; cat > "$t"; mv -f "$t" "$1"; rm -f "$1-wal" "$1-shm"'
            for src, dst in ((snap.get("db"), db_path), (snap.get("key"), dst_key)):
                if src:
                    with open(src, "rb") as f:
                        self._sh(self._as_user() + ["sh", "-c", script, "acr-restore", str(dst)], f"restore {Path(dst).name} (as service user)", stdin=f)
            self.log("update: database and vault key restored from the pre-update backup")
            return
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
    def _sh(self, cmd, what, timeout=900, stdin=None):
        self.log(f"update: {what}: {' '.join(map(str, cmd))[:200]}")
        kw = {"stdin": stdin} if stdin is not None else {}
        r = self.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout, **kw)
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
        elif self.kind == "checkout":
            self._install_checkout(art)
        else:
            raise UpdateError(f"cannot install for kind {self.kind}")

    # -- "checkout" layout: everything that touches the service user's files runs AS that user (runuser), so root never
    #    writes into a directory the web app could have filled with symlinks. Root only reads the verified tarball.
    def _as_user(self):
        user = os.environ.get("ACR_SERVICE_USER", "")
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
            raise UpdateError("ACR_SERVICE_USER is not set to a valid user name")
        return ["runuser", "-u", user, "--"]

    def _install_checkout(self, art: Path):
        code = os.environ.get("ACR_CODE_DIR", "")
        if not code or not os.path.isabs(code):
            raise UpdateError("ACR_CODE_DIR is not set")
        py = os.environ.get("ACR_SERVICE_PYTHON", "")
        script = ('set -e; umask 022; cd "$1"; rm -rf app.prev; if [ -d app ]; then mv app app.prev; fi; '
                  'tar -xzf - --strip-components=1 --no-same-owner --no-same-permissions; rm -rf app.prev; '
                  'find app -name __pycache__ -prune -exec rm -rf {} +; '
                  'if [ -n "$2" ]; then "$2" -m pip install -q --disable-pip-version-check -r requirements.txt; fi')
        with open(art, "rb") as f:
            self._sh(self._as_user() + ["sh", "-c", script, "acr-install", code, py], "install source tree (as service user)", stdin=f)
        self._write_version_dropin(art)

    def _write_version_dropin(self, art: Path):
        """Keep ACR_BUILD_DATE / ACR_GIT_SHA in the unit's drop-in in step with the code (read from the verified tarball)."""
        dropin = os.environ.get("ACR_VERSION_DROPIN", "")
        if not dropin:
            return
        info = {}
        with tarfile.open(art) as t:
            for m in t.getmembers():
                if m.isfile() and m.name.count("/") == 1 and m.name.endswith("/BUILD_INFO") and m.size < 4096:
                    for line in t.extractfile(m).read().decode("utf-8", "replace").splitlines():
                        k, _, v = line.partition("=")
                        info[k.strip()] = v.strip()
        date, sha = info.get("ACR_BUILD_DATE", ""), info.get("ACR_GIT_SHA", "")
        if not (re.fullmatch(r"\d{4}-\d{2}-\d{2}", date) and re.fullmatch(r"[0-9a-f]{7,40}", sha)):
            self.log("update: no BUILD_INFO in the package: version drop-in left as it is"); return
        p = Path(dropin)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"[Service]\nEnvironment=ACR_GIT_SHA={sha}\nEnvironment=ACR_BUILD_DATE={date}\n")
        self._sh(["systemctl", "daemon-reload"], "systemd daemon-reload")

    def acr_cmd(self):
        w = Path(self.prefix) / "acr"
        return [str(w)] if w.exists() and os.name != "nt" else [sys.executable, "-m", "app.cli"]

    def migrate(self):
        if self.kind == "checkout":
            data = os.environ.get("ACR_DATA_DIR", "")
            script = ('cd "$1" && set -a && if [ -f .env ]; then . ./.env; fi; set +a; '
                      'export ACR_DATA_DIR="$3"; exec "$2" -m app.cli migrate')
            py = os.environ.get("ACR_SERVICE_PYTHON", "") or "python3"
            self._sh(self._as_user() + ["sh", "-c", script, "acr-migrate", os.environ.get("ACR_CODE_DIR", ""), py, data], "migrate (as service user)")
            return
        self._sh(self.acr_cmd() + ["migrate"], "migrate")

    def restart(self):
        custom = os.environ.get("ACR_UPDATE_RESTART_CMD", "")
        if custom:  # hosts without systemd/Task Scheduler (or a supervisor of your own)
            self._sh(["sh", "-c", custom], "restart (ACR_UPDATE_RESTART_CMD)")
        elif os.name == "nt":
            self._sh(["powershell", "-NoProfile", "-Command", "Stop-ScheduledTask 'Auto-Certificate-Renewal'; Start-ScheduledTask 'Auto-Certificate-Renewal'"], "restart task")
        elif shutil.which("systemctl") and Path("/run/systemd/system").exists() and os.environ.get("ACR_UPDATE_NO_RESTART") != "1":
            unit = os.environ.get("ACR_SERVICE_UNIT", "") or "acr.service"
            if not re.fullmatch(r"[A-Za-z0-9@_.:-]{1,100}\.service", unit):
                raise UpdateError(f"ACR_SERVICE_UNIT {unit!r} is not a service unit name")
            self._sh(["systemctl", "restart", unit], "restart service")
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


def _check_owned_regular(p: Path):
    """When root backs up for a service user: refuse symlinks, hard links and files not owned by that user."""
    user = os.environ.get("ACR_SERVICE_USER")
    if not user or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import pwd
    st = os.lstat(p)
    import stat as _st
    if not _st.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != pwd.getpwnam(user).pw_uid:
        raise UpdateError(f"{p.name} is not a plain file owned by {user}: refusing to back it up as root")


def _same_owner_link(path: Path, like: Path):
    try:
        st, lst = like.lstat(), path.lstat()
        if hasattr(os, "geteuid") and os.geteuid() == 0 and lst.st_uid == 0 and st.st_uid != 0:
            os.lchown(path, st.st_uid, st.st_gid)
    except (FileNotFoundError, OSError):
        pass


def _local_health(expected: str) -> bool:
    url = os.environ.get("ACR_HEALTH_URL", "")
    if url:  # the GUI install helper (stdlib only: it may run on the system Python)
        import ssl as _ssl
        import urllib.request as _ur
        ctx = _ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = _ssl.CERT_NONE  # 127.0.0.1 self-check
        opener = _ur.build_opener(_ur.ProxyHandler({}), _ur.HTTPSHandler(context=ctx))
        with opener.open(url, timeout=5) as r:
            return r.status == 200 and json.loads(r.read(65536)).get("version") == expected
    import httpx
    port = os.environ.get("ACR_PORT", "8443")
    scheme = "https" if os.environ.get("ACR_TLS_CERT") else "http"
    r = httpx.get(f"{scheme}://127.0.0.1:{port}/healthz", verify=False, timeout=5, trust_env=False)
    return r.status_code == 200 and r.json().get("version") == expected


# ---------- "Check for updates" button (runs only when an admin clicks) ----------
def gui_check(pre=None, http_get=None) -> dict:
    r = T.check(spec(), pre=pre, http_get=http_get)
    r["kind"] = detect_kind()
    return r


def gui_download(cfg, pre=None, http_get=None, run=subprocess.run) -> dict:
    """Check, then download + verify the newest package for this install type into <data>/updates/gui-<version>/.
    Installing stays `acr update` (root/elevated: backup, migrate, health check, rollback)."""
    r = gui_check(pre=pre, http_get=http_get)
    if r["status"] != "update-available":
        return r
    if r["kind"] == "container":
        return {**r, "status": "refused", "message": "Container install: pull or load the new image tag instead (docs/UPDATING.md)."}
    rel = r["latest"]
    dest = Path(getattr(cfg, "data_dir", os.environ.get("ACR_DATA_DIR", "./data"))) / "updates" / f"gui-{rel['version']}"
    try:
        v = T.download(spec(), rel, r["kind"], dest, http_get=http_get, run=run)
    except T.UpdateError as e:
        return {**r, "status": "refused", "message": f"Download refused: {e}"}
    rb_note = ""
    cur = version.VERSION
    prev = next((x for x in (r.get("releases") or []) if T.parse_version(x["version"]) == T.parse_version(cur)), None)
    if prev is None:
        try:
            prev = next((x for x in T.list_releases(spec(), http_get or T.make_http_get(spec(), timeout=60))
                         if T.parse_version(x["version"]) == T.parse_version(cur)), None)
        except T.UpdateError:
            prev = None
    if prev is not None:  # code rollback copy for the GUI Install button (the helper re-verifies it)
        try:
            T.download(spec(), prev, r["kind"], dest / "rollback", http_get=http_get, run=run)
            rb_note = f" A verified copy of the installed {cur} is kept for rollback."
        except T.UpdateError as e:
            rb_note = f" No rollback copy of {cur}: {e}"
    else:
        rb_note = f" No published release matches the installed {cur}, so there is no code rollback copy."
    return {**r, "status": "downloaded", "verified": v,
            "message": f"Auto-Certificate-Renewal {rel['version']} downloaded and verified (signature {v['key_id']}, "
                       "SHA-256 match)." + rb_note}
