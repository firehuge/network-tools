"""GUI "Install" button: a small root-owned helper that installs an already downloaded, signed ACR release.

Privilege boundary (the web app is treated as possibly compromised):
  * The web app (non-root) can only write ONE file: <data>/update-requests/install.json = {"version": "X", "at": <epoch>}.
    Nothing else in it is read. No paths, no commands, no options.
  * A root systemd unit (acr-update-helper-<instance>.path on change, plus .timer once a minute for scheduled installs)
    runs this module from a ROOT-OWNED copy in /usr/local/lib/acr-update-helper/<instance>/ with settings from the
    root-owned /etc/acr-update-helper/<instance>.env (written once by `sudo acr update --enable-gui-install`).
  * The helper copies the release files out of <data>/updates/gui-<version>/ into its own root-only work dir (no
    symlinks, regular files, size-capped), then re-verifies everything there: Ed25519 SHA256SUMS.sig against the pinned
    keys (a pubkeys file only if root-owned), SHA-256 of release.json and the package, release.json name/version.
  * It refuses anything that is not strictly newer than BOTH the installed code and the last version it recorded itself
    (root-owned state), so a tampered version.py in a user-owned checkout cannot downgrade. It needs a verified copy of
    the installed version for code rollback, and runs the normal Updater path: backup, install, migrate, restart,
    health check, automatic rollback.
  * In a user-owned checkout every write into the service user's files runs AS that user (runuser); root only reads.
  * The most a compromised web app can do: ask for a genuinely signed, newer release to be installed (now or later),
    or cancel that request.

Nothing here contacts the network except `enable` for a checkout (it fetches the signed release of the installed
version to copy the helper code from, unless given --from). Never automatic: installs happen only after an admin asks.
Linux + systemd only. Windows MSI and containers keep the CLI / image steps (docs/UPDATING.md).
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import toolupdate as T, update as U, version as V

HELPER_ROOT = Path("/usr/local/lib/acr-update-helper")
CONF_DIR = Path("/etc/acr-update-helper")
STATE_ROOT = Path("/var/lib/acr-update-helper")
SPOOL = "update-requests"
REQUEST = "install.json"
MAX_REQUEST = 256
MAX_FILE = T.MAX_ASSET_BYTES
HEALTH_TIMEOUT = 180  # seconds for /healthz to report the new (or, after rollback, the old) version
SEMVER = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.]{1,30})?")
INSTANCE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
MODULES = ("__init__.py", "toolupdate.py", "update.py", "version.py", "install_helper.py")
CONF_KEYS = ("INSTANCE", "LAYOUT", "KIND", "DATA_DIR", "CODE_DIR", "SERVICE_USER", "SERVICE_UNIT", "HEALTH_URL",
             "SERVICE_PYTHON", "INSTALL_ARGS", "VERSION_DROPIN", "PREFIX", "MASTER_KEY_FILE", "PUBKEYS_FILE")
ACK_TEXT = ("I understand that installing restarts Auto-Certificate-Renewal: the web UI and API are down for a short "
            "time (usually under a minute) and anything due runs once it is back. A backup of the database and vault "
            "key is taken first, database migrations run, and if the health check fails the previous version and the "
            "backup are restored automatically.")


class HelperError(Exception):
    pass


# ---------------------------------------------------------------- request file (web side writes, helper reads)
def parse_request(raw: bytes, now: float) -> dict:
    """The ONLY input the helper takes from the web app. Strict: exactly {"version": semver, "at": int epoch}."""
    if len(raw) > MAX_REQUEST:
        raise HelperError("request too large")
    try:
        obj = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise HelperError("request is not ASCII JSON") from None
    if not isinstance(obj, dict) or set(obj) != {"version", "at"}:
        raise HelperError("request must have exactly the keys version and at")
    v, at = obj["version"], obj["at"]
    if not isinstance(v, str) or not SEMVER.fullmatch(v):
        raise HelperError("version is not a plain semantic version")
    if not isinstance(at, int) or isinstance(at, bool) or not (now - 7 * 86400 <= at <= now + 400 * 86400):
        raise HelperError("at must be an integer epoch time within the next 400 days")
    return {"version": v, "at": at}


def spool_dir(data_dir) -> Path:
    return Path(data_dir) / SPOOL


def write_request(data_dir, version: str, at: int) -> dict:
    """Web side (service user). One pending install at a time."""
    parse_request(json.dumps({"version": version, "at": int(at)}).encode(), time.time())
    d = spool_dir(data_dir)
    d.mkdir(mode=0o700, exist_ok=True)
    if (d / REQUEST).exists():
        raise HelperError("an install is already pending: cancel it first")
    tmp = d / f".{REQUEST}.{os.getpid()}"
    tmp.write_text(json.dumps({"version": version, "at": int(at)}))
    os.replace(tmp, d / REQUEST)
    return {"version": version, "at": int(at)}


def read_pending(data_dir) -> dict | None:
    p = spool_dir(data_dir) / REQUEST
    try:
        return parse_request(p.read_bytes(), time.time())
    except (OSError, HelperError):
        return None


def cancel_request(data_dir) -> bool:
    try:
        (spool_dir(data_dir) / REQUEST).unlink()
        return True
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------- what the web page shows
def find_instance(data_dir, state_root=None) -> dict | None:
    """The helper's public summary (root-written helper.json) for this data dir, if the helper is enabled."""
    state_root = state_root or STATE_ROOT
    try:
        want = os.path.realpath(str(data_dir))
        for p in sorted(Path(state_root).glob("*/helper.json")):
            try:
                h = json.loads(p.read_text())
            except (OSError, ValueError):
                continue
            if os.path.realpath(h.get("data_dir", "")) == want:
                h["state_dir"] = str(p.parent)
                return h
    except OSError:
        pass
    return None


def read_status(state_dir) -> dict:
    try:
        return json.loads((Path(state_dir) / "status.json").read_text())
    except (OSError, ValueError):
        return {}


def read_events(state_dir, after: int = 0) -> list[dict]:
    out = []
    try:
        with open(Path(state_dir) / "events.jsonl", encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict) and isinstance(e.get("id"), int) and e["id"] > after:
                    out.append(e)
    except OSError:
        pass
    return out


def ready_download(data_dir, current: str, kind: str, keys=None) -> dict | None:
    """Newest gui-<version> download that verifies and is newer than `current` (shown with the Install button)."""
    best = None
    for d in Path(data_dir, "updates").glob("gui-*"):
        v = d.name[4:]
        if not SEMVER.fullmatch(v):
            continue
        try:
            if not T.newer(v, current):
                continue
        except T.UpdateError:
            continue
        if best is None or T.newer(v, best[0]):
            best = (v, d)
    if best is None:
        return None
    v, d = best
    up = U.Updater(cfg=None, kind=kind, log=lambda *_: None, keys=keys)
    try:
        f = up.verify_dir(d)
    except (T.UpdateError, OSError, ValueError, KeyError) as e:
        return {"version": v, "ok": False, "error": str(e)}
    if T.parse_version(f.version) != T.parse_version(v):
        return {"version": v, "ok": False, "error": "release.json does not match the folder name"}
    rb = None
    if (d / "rollback").is_dir():
        try:
            rb = up.verify_dir(d / "rollback").version
        except (T.UpdateError, OSError, ValueError, KeyError):
            rb = None
    return {"version": v, "ok": True, "key_id": f.key_id, "asset": f.artifact.name, "rollback": rb,
            "rollback_ok": rb is not None and T.parse_version(rb) == T.parse_version(current)}


def local_zone() -> str:
    """Server time zone for the schedule field, e.g. 'America/Chicago (CST)'."""
    abbr = time.strftime("%Z") or "local"
    name = os.environ.get("TZ", "")
    if not name:
        try:
            real = os.path.realpath("/etc/localtime")
            name = real.split("zoneinfo/", 1)[1] if "zoneinfo/" in real else ""
        except OSError:
            name = ""
        if not name:
            try:
                name = Path("/etc/timezone").read_text().strip()
            except OSError:
                name = ""
    return f"{name} ({abbr})" if name and name != abbr else abbr


def fmt_local(epoch) -> str:
    return time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(int(epoch)))


# ---------------------------------------------------------------- helper config + trust checks (root side)
@dataclass
class Conf:
    instance: str
    layout: str            # system | checkout
    kind: str              # deb | rpm | source | checkout
    data_dir: str
    code_dir: str
    service_user: str
    service_unit: str
    health_url: str
    service_python: str = ""
    install_args: str = ""
    version_dropin: str = ""
    prefix: str = "/opt/acr"
    master_key_file: str = ""
    pubkeys_file: str = ""
    state_dir: str = ""
    extra: dict = field(default_factory=dict)

    def dump(self) -> str:
        vals = {"INSTANCE": self.instance, "LAYOUT": self.layout, "KIND": self.kind, "DATA_DIR": self.data_dir,
                "CODE_DIR": self.code_dir, "SERVICE_USER": self.service_user, "SERVICE_UNIT": self.service_unit,
                "HEALTH_URL": self.health_url, "SERVICE_PYTHON": self.service_python, "INSTALL_ARGS": self.install_args,
                "VERSION_DROPIN": self.version_dropin, "PREFIX": self.prefix, "MASTER_KEY_FILE": self.master_key_file,
                "PUBKEYS_FILE": self.pubkeys_file}
        return "# written by `acr update --enable-gui-install`; root-owned; read only by the root install helper\n" + \
            "".join(f"{k}={v}\n" for k, v in vals.items())


def _validate(c: Conf) -> Conf:
    if not INSTANCE.fullmatch(c.instance):
        raise HelperError("bad instance name")
    if c.layout not in ("system", "checkout") or c.kind not in ("deb", "rpm", "source", "checkout"):
        raise HelperError("bad layout/kind")
    if (c.layout == "checkout") != (c.kind == "checkout"):
        raise HelperError("layout and kind disagree")
    for p in (c.data_dir, c.code_dir):
        if not p or not os.path.isabs(p) or ".." in p.split("/"):
            raise HelperError("DATA_DIR and CODE_DIR must be absolute paths")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", c.service_user):
        raise HelperError("bad SERVICE_USER")
    if not re.fullmatch(r"[A-Za-z0-9@_.:-]{1,100}\.service", c.service_unit):
        raise HelperError("bad SERVICE_UNIT")
    if not re.fullmatch(r"https?://(127\.0\.0\.1|\[::1\]|localhost|[0-9.]{7,15})(:\d{1,5})?/healthz", c.health_url):
        raise HelperError("HEALTH_URL must be http(s)://<local address>:<port>/healthz")
    if c.version_dropin and not re.fullmatch(r"/etc/systemd/system/[A-Za-z0-9@_.:-]+\.service\.d/[A-Za-z0-9_.-]+\.conf", c.version_dropin):
        raise HelperError("VERSION_DROPIN must be a drop-in under /etc/systemd/system")
    c.state_dir = c.state_dir or str(STATE_ROOT / c.instance)
    return c


def parse_conf(text: str) -> Conf:
    vals = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, sep, v = line.partition("=")
        if not sep or k not in CONF_KEYS:
            raise HelperError(f"unexpected line in helper config: {k[:40]!r}")
        vals[k] = v
    try:
        c = Conf(instance=vals["INSTANCE"], layout=vals["LAYOUT"], kind=vals["KIND"], data_dir=vals["DATA_DIR"],
                 code_dir=vals["CODE_DIR"], service_user=vals["SERVICE_USER"], service_unit=vals["SERVICE_UNIT"],
                 health_url=vals["HEALTH_URL"], service_python=vals.get("SERVICE_PYTHON", ""),
                 install_args=vals.get("INSTALL_ARGS", ""), version_dropin=vals.get("VERSION_DROPIN", ""),
                 prefix=vals.get("PREFIX", "/opt/acr"), master_key_file=vals.get("MASTER_KEY_FILE", ""),
                 pubkeys_file=vals.get("PUBKEYS_FILE", ""))
    except KeyError as e:
        raise HelperError(f"helper config is missing {e.args[0]}") from None
    return _validate(c)


def trusted_path(p, must_exist=True) -> bool:
    """True if p and every parent directory are owned by root and not writable by group/other (sticky dirs excepted)."""
    p = Path(os.path.abspath(str(p)))
    for q in [p] + list(p.parents):
        try:
            st = os.lstat(q)
        except FileNotFoundError:
            if must_exist:
                return False
            continue
        if stat.S_ISLNK(st.st_mode):
            try:
                tgt = os.path.realpath(q)
            except OSError:
                return False
            if not trusted_path(tgt):
                return False
            continue
        if st.st_uid != 0:
            return False
        if st.st_mode & 0o022 and not (stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX and q != p):
            return False
    return True


# ---------------------------------------------------------------- state (root-owned)
class State:
    def __init__(self, d, check_owner=True):
        self.d = Path(d)
        self.d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.d, 0o755)
        self.check_owner = check_owner

    def status(self) -> dict:
        return read_status(self.d)

    def save_status(self, st: dict):
        st["updated"] = int(time.time())
        tmp = self.d / ".status.tmp"
        tmp.write_text(json.dumps(st, indent=1, default=str))
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.d / "status.json")

    def event(self, kind: str, **detail) -> dict:
        st = self.status()
        n = int(st.get("last_event", 0)) + 1
        e = {"id": n, "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": kind, **detail}
        with open(self.d / "events.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(e, default=str) + "\n")
        os.chmod(self.d / "events.jsonl", 0o644)
        st["last_event"] = n
        self.save_status(st)
        print(f"acr-update-helper: {kind} {json.dumps(detail, default=str)[:400]}", flush=True)
        return e


# ---------------------------------------------------------------- reading the untrusted data dir safely
def _open_dir_nofollow(path: str, uid: int | None):
    """Open an absolute directory path without following a symlink in its last component; check the owner."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    st = os.fstat(fd)
    if uid is not None and st.st_uid not in (uid, 0):
        os.close(fd)
        raise HelperError(f"{path} is not owned by the service user")
    return fd


def _sub_dir(dfd: int, name: str):
    if "/" in name or name in ("", ".", ".."):
        raise HelperError("bad directory name")
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)


def _read_file(dfd: int, name: str, limit: int) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HelperError(f"{name} is not a regular file")
        if st.st_size > limit:
            raise HelperError(f"{name} is too large")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > limit:
                raise HelperError(f"{name} is too large")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _copy_release(src_fd: int, dest: Path, kind: str) -> None:
    """Copy only SHA256SUMS, SHA256SUMS.sig, release.json and the one package for this kind into a root-only dir."""
    dest.mkdir(parents=True, exist_ok=True)
    os.chmod(dest, 0o700)
    sums = _read_file(src_fd, "SHA256SUMS", 1 << 16)
    names = ["SHA256SUMS.sig", "release.json", U.pick_asset(T.parse_sums(sums), kind)]
    (dest / "SHA256SUMS").write_bytes(sums)
    for n in names:
        if "/" in n:
            raise HelperError("bad file name in SHA256SUMS")
        (dest / n).write_bytes(_read_file(src_fd, n, MAX_FILE if n not in ("SHA256SUMS.sig", "release.json") else 1 << 16))
    for p in dest.iterdir():
        os.chmod(p, 0o600)


def installed_version(code_dir: str) -> str:
    raw = Path(code_dir, "app", "version.py").read_text(encoding="utf-8", errors="replace")[:20000]
    m = re.search(r'^VERSION = "([^"]+)"', raw, re.M)
    if not m or not SEMVER.fullmatch(m.group(1)):
        raise HelperError("cannot read the installed version")
    return m.group(1)


def _keys(c: Conf) -> dict:
    """Pinned keys, plus an admin pubkeys file only if it is root-owned and protected (revoked keys always refused)."""
    if c.pubkeys_file:
        if not trusted_path(c.pubkeys_file):
            raise HelperError("PUBKEYS_FILE is not root-owned and protected: refusing it")
        os.environ["ACR_UPDATE_PUBKEYS_FILE"] = c.pubkeys_file
    else:
        os.environ.pop("ACR_UPDATE_PUBKEYS_FILE", None)
    return T.trusted_keys(U.spec())


def _clean_env(c: Conf):
    """Security-relevant settings come only from the root-owned helper config, never from the service's .env."""
    keep = {k: os.environ[k] for k in ("LANG", "LC_ALL", "TZ") if k in os.environ}
    os.environ.clear()
    os.environ.update(keep)
    os.environ.update({
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "ACR_DATA_DIR": c.data_dir, "ACR_SERVICE_USER": c.service_user, "ACR_SERVICE_UNIT": c.service_unit,
        "ACR_HEALTH_URL": c.health_url, "ACR_CODE_DIR": c.code_dir, "ACR_PREFIX": c.prefix,
        "ACR_BUILD_DATE": "helper", "ACR_UPDATE_DISABLED": "true"})  # the helper never asks GitHub for anything
    for k, v in (("ACR_SERVICE_PYTHON", c.service_python), ("ACR_INSTALL_ARGS", c.install_args),
                 ("ACR_VERSION_DROPIN", c.version_dropin), ("ACR_MASTER_KEY_FILE", c.master_key_file)):
        if v:
            os.environ[k] = v


# ---------------------------------------------------------------- the helper run (root)
def run(c: Conf, now=time.time, updater=None, check_owner=True, timer=None) -> dict:
    """One pass: look at the request, schedule / cancel / install. Safe to run as often as systemd likes.
    timer(on: bool) starts/stops the once-a-minute timer, which only runs while an install is scheduled."""
    st_obj = State(c.state_dir, check_owner)
    lock = open(Path(c.state_dir) / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return {"status": "busy"}
    try:
        res = _run_locked(c, st_obj, now, updater, check_owner)
        if timer:
            try:
                timer(res.get("status") == "scheduled")
            except Exception as e:  # a missed timer only delays a scheduled install until the next request/boot run
                print(f"acr-update-helper: timer control failed: {e}", flush=True)
        return res
    finally:
        lock.close()


def _service_uid(c: Conf, check_owner: bool):
    if not check_owner:
        return None
    import pwd
    return pwd.getpwnam(c.service_user).pw_uid


def _run_locked(c: Conf, S: State, now, updater, check_owner) -> dict:
    status = S.status()
    uid = _service_uid(c, check_owner)
    try:
        dfd = _open_dir_nofollow(c.data_dir, uid)
    except (OSError, HelperError) as e:
        return {"status": "error", "error": f"data dir: {e}"}
    try:
        try:
            sfd = _sub_dir(dfd, SPOOL)
        except FileNotFoundError:
            sfd = None
        raw = None
        if sfd is not None:
            try:
                raw = _read_file(sfd, REQUEST, MAX_REQUEST + 1)
            except FileNotFoundError:
                raw = None
            except OSError as e:  # symlink (ELOOP), FIFO, ...: never followed, never read
                _unlink(sfd, REQUEST)
                S.event("rejected", error=f"request file is not a plain file ({e.strerror or e})")
                return {"status": "rejected"}
            except HelperError as e:
                _unlink(sfd, REQUEST)
                S.event("rejected", error=str(e))
                return {"status": "rejected"}
        pend = status.get("pending")
        if raw is None:
            if pend:  # the admin cancelled (the web app removed the request)
                S.event("cancelled", version=pend.get("version"), at=pend.get("at"))
                status = S.status(); status.pop("pending", None); status["state"] = "idle"; S.save_status(status)
                return {"status": "cancelled"}
            return {"status": "idle"}
        try:
            req = parse_request(raw, now())
        except HelperError as e:
            _unlink(sfd, REQUEST)
            S.event("rejected", error=str(e))
            status = S.status(); status.pop("pending", None); status["state"] = "idle"; S.save_status(status)
            return {"status": "rejected", "error": str(e)}
        if req["at"] > now():
            if pend != req:
                if pend:
                    S.event("cancelled", version=pend.get("version"), at=pend.get("at"), replaced=True)
                S.event("scheduled", version=req["version"], at=req["at"], at_local=fmt_local(req["at"]))
                status = S.status(); status["pending"] = req; status["state"] = "scheduled"; S.save_status(status)
            return {"status": "scheduled", **req}
        # due: claim it (removing the request is what makes a later cancel impossible)
        _unlink(sfd, REQUEST)
        status = S.status(); status.pop("pending", None); status["state"] = "running"
        status["running"] = {"version": req["version"], "started": int(now())}; S.save_status(status)
        S.event("start", version=req["version"])
        try:
            res = _install(c, S, dfd, req["version"], now, updater)
        except Exception as e:  # anything before the Updater ran: nothing was changed
            res = {"status": "refused", "to": req["version"], "error": str(e)[:600]}
        evt = {"updated": "success", "rolled back": "rollback", "rollback incomplete": "rollback"}.get(res["status"], "failure")
        if evt == "rollback":
            S.event("failure", version=req["version"], error=res.get("error", "")[:600])
        S.event(evt, version=req["version"], result=res.get("status"), error=res.get("error", "")[:600],
                backup=res.get("backup"), rollback=(res.get("rollback") or {}).get("steps"))
        status = S.status(); status.pop("running", None); status["state"] = "idle"
        status["last"] = {"version": req["version"], "status": res["status"], "finished": int(now()),
                          "error": res.get("error", "")[:600], "backup": res.get("backup")}
        if res["status"] == "updated":
            status["installed"] = req["version"]
        S.save_status(status)
        return res
    finally:
        try:
            if 'sfd' in locals() and sfd is not None:
                os.close(sfd)
        finally:
            os.close(dfd)


def _unlink(dfd, name):
    try:
        os.unlink(name, dir_fd=dfd)
    except FileNotFoundError:
        pass


def _install(c: Conf, S: State, dfd: int, want: str, now, updater) -> dict:
    status = S.status()
    cur = installed_version(c.code_dir)
    floor = status.get("installed") or cur
    for base in {cur, floor}:
        if not T.newer(want, base):
            raise HelperError(f"{want} is not newer than {base}: downgrades and re-installs are refused")
    work = Path(c.state_dir) / "work" / time.strftime("%Y%m%dT%H%M%S", time.localtime(now()))
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chmod(work.parent, 0o700); os.chmod(work, 0o700)
    ufd = _sub_dir(dfd, "updates")
    try:
        gfd = _sub_dir(ufd, f"gui-{want}")
        try:
            _copy_release(gfd, work / "new", c.kind)
            try:
                rfd = _sub_dir(gfd, "rollback")
            except FileNotFoundError:
                raise HelperError(f"no rollback copy of the installed {cur} next to the download: click Download "
                                  "and verify again, or use `sudo acr update` (it can fetch one)") from None
            try:
                _copy_release(rfd, work / "old", c.kind)
            finally:
                os.close(rfd)
        finally:
            os.close(gfd)
    finally:
        os.close(ufd)
    keys = _keys(c)
    log_lines = []

    def log(msg):
        log_lines.append(str(msg)); print(msg, flush=True)

    up = updater(c, log, keys) if updater else U.Updater(cfg=_Cfg(c), kind=c.kind, log=log, keys=keys, prefix=c.prefix)
    new = up.verify_dir(work / "new")
    if T.parse_version(new.version) != T.parse_version(want):
        raise HelperError(f"the download is {new.version}, not the requested {want}")
    old = up.verify_dir(work / "old")
    if T.parse_version(old.version) != T.parse_version(cur):
        raise HelperError(f"the rollback copy is {old.version}, but {cur} is installed")
    res = up.apply(new, cur, old, work, health_timeout=HEALTH_TIMEOUT)
    (work / "helper.log").write_text("\n".join(log_lines)[-200000:])
    if res["status"] == "updated":
        try:
            refresh_helper_code(c, new.artifact)
        except Exception as e:  # the install worked; the helper keeps its previous (verified) copy
            log(f"helper code not refreshed: {e}")
    _prune(Path(c.state_dir) / "work", keep=3)
    return res


class _Cfg:
    def __init__(self, c: Conf):
        self.data_dir = c.data_dir
        self.db_path = str(Path(c.data_dir) / "acr.db")


def _prune(d: Path, keep: int):
    runs = sorted(p for p in d.iterdir() if p.is_dir())
    for p in runs[:-keep]:
        shutil.rmtree(p, ignore_errors=True)


# ---------------------------------------------------------------- root-owned helper copy + systemd units
def helper_dir(instance: str) -> Path:
    return HELPER_ROOT / instance


def install_helper_code(instance: str, files: dict[str, bytes], root: Path = HELPER_ROOT):
    """Write the helper's own copy (root:root 0755/0644). files: module name -> bytes."""
    d = root / instance / "app"
    tmp = root / instance / "app.new"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    for n in MODULES:
        (tmp / n).write_bytes(files[n])
        os.chmod(tmp / n, 0o644)
    os.chmod(tmp, 0o755); os.chmod(root / instance, 0o755); os.chmod(root, 0o755)
    shutil.rmtree(d, ignore_errors=True)
    os.replace(tmp, d)
    (root / instance / "run.py").write_text(RUN_PY)
    os.chmod(root / instance / "run.py", 0o644)


def modules_from_tarball(art) -> dict[str, bytes]:
    out = {}
    with tarfile.open(art) as t:
        for m in t.getmembers():
            parts = m.name.split("/")
            if m.isfile() and len(parts) == 3 and parts[1] == "app" and parts[2] in MODULES and m.size < 1 << 20:
                out[parts[2]] = t.extractfile(m).read()
    missing = [n for n in MODULES if n not in out]
    if missing:
        raise HelperError(f"the package has no {', '.join(missing)}")
    return out


def modules_from_dir(app_dir) -> dict[str, bytes]:
    return {n: Path(app_dir, n).read_bytes() for n in MODULES}


def refresh_helper_code(c: Conf, artifact: Path):
    """After a good install: the helper's copy follows the verified new version."""
    if c.kind in ("checkout", "source") and str(artifact).endswith(".tar.gz"):
        files = modules_from_tarball(artifact)
    elif trusted_path(Path(c.code_dir) / "app"):
        files = modules_from_dir(Path(c.code_dir) / "app")
    else:
        raise HelperError("installed code is not root-owned")
    install_helper_code(c.instance, files)


RUN_PY = '''# root-owned entry point for the ACR GUI install helper (generated by `acr update --enable-gui-install`)
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app.install_helper import main
sys.exit(main(sys.argv[1:]))
'''


def _doc_url():
    u = V.LATEST_URL
    return u if re.fullmatch(r"https://[\w./~%-]+", u or "") else "https://github.com/"


def unit_files(c: Conf, python: str) -> dict[str, str]:
    name = f"acr-update-helper-{c.instance}"
    run = f"{python} -I -B {helper_dir(c.instance)}/run.py run {c.instance}"
    spool = spool_dir(c.data_dir)
    return {
        f"{name}.service": f"""[Unit]
Description=ACR GUI install helper ({c.instance}): installs an admin-requested, signed ACR release
Documentation={_doc_url()}
After=network-online.target
StartLimitIntervalSec=0
# Runs as root only to install. It reads one strict request file and re-verifies the signed release itself.

[Service]
Type=oneshot
ExecStart={run}
TimeoutStartSec=45min
PrivateTmp=yes
UMask=0077
Nice=5

[Install]
# one pass at boot: a scheduled install that was pending at shutdown re-arms its timer
WantedBy=multi-user.target
""",
        f"{name}.path": f"""[Unit]
Description=ACR GUI install helper ({c.instance}): watch for Install requests

[Path]
PathModified={spool}
Unit={name}.service

[Install]
WantedBy=multi-user.target
""",
        f"{name}.timer": f"""[Unit]
Description=ACR GUI install helper ({c.instance}): start a scheduled install on time
# Started by the helper only while an install is scheduled (not enabled at boot; see the .service [Install]).

[Timer]
OnCalendar=*-*-* *:*:00
AccuracySec=5s
Unit={name}.service
""",
    }


# ---------------------------------------------------------------- enable / disable / status (CLI, root)
def _unit_props(unit: str, run) -> dict:
    r = run(["systemctl", "show", unit, "-p", "User", "-p", "WorkingDirectory", "-p", "ExecStart", "-p", "Environment",
             "-p", "EnvironmentFiles", "-p", "DropInPaths", "-p", "LoadState"], capture_output=True, text=True, timeout=30)
    props = {}
    for line in (r.stdout or "").splitlines():
        k, _, v = line.partition("=")
        # systemd prints one line per EnvironmentFile=; keep all of them (a later line must not hide acr.env,
        # which holds ACR_TLS_CERT, or the health URL would be guessed as http on an HTTPS server).
        if k in props and k == "EnvironmentFiles":
            props[k] = props[k] + "\n" + v
        else:
            props[k] = v
    return props


def _env_from_unit(props: dict) -> dict:
    env = {}
    for f in re.findall(r"(\S+) \(ignore_errors=\w+\)", props.get("EnvironmentFiles", "")):
        try:
            for line in Path(f).read_text().splitlines():
                k, sep, v = line.strip().partition("=")
                if sep and re.fullmatch(r"[A-Z_][A-Z0-9_]*", k):
                    env[k] = v.strip().strip('"').strip("'")
        except OSError:
            pass
    for part in props.get("Environment", "").split():
        k, sep, v = part.partition("=")
        if sep:
            env[k] = v
    return env


def _find_unit_for(code_dir: str, run) -> str | None:
    r = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain"], capture_output=True, text=True, timeout=30)
    for line in (r.stdout or "").splitlines():
        u = line.split()[0] if line.split() else ""
        if not u.endswith(".service") or u.startswith("acr-update-helper"):
            continue
        p = _unit_props(u, run)
        if os.path.realpath(p.get("WorkingDirectory", "") or "/nonexistent") == os.path.realpath(code_dir) and "app.main" in p.get("ExecStart", ""):
            return u
    return None


def detect_conf(instance: str | None, unit: str | None, health_url: str | None, run=None) -> Conf:
    import subprocess
    run = run or subprocess.run
    code_dir = str(Path(__file__).resolve().parent.parent)
    system = trusted_path(Path(code_dir) / "app")
    layout = "system" if system else "checkout"
    kind = U.detect_kind() if system else "checkout"
    if kind not in ("deb", "rpm", "source", "checkout"):
        raise HelperError(f"the GUI install helper does not support {kind} installs (see docs/UPDATING.md)")
    unit = unit or ("acr.service" if system else _find_unit_for(code_dir, run))
    if not unit:
        raise HelperError(f"no systemd service runs {code_dir}: pass --service-unit NAME.service")
    props = _unit_props(unit, run)
    if props.get("LoadState") not in (None, "", "loaded"):
        raise HelperError(f"{unit} is not a loaded systemd unit")
    env = {**_env_from_unit(props)}
    user = props.get("User") or ("acr" if system else "")
    if not user or user == "root":
        raise HelperError(f"{unit} must run as a non-root User=")
    data = env.get("ACR_DATA_DIR") or os.environ.get("ACR_DATA_DIR") or ("/var/lib/acr" if system else str(Path(code_dir) / "data"))
    if not os.path.isabs(data):
        data = os.path.normpath(os.path.join(props.get("WorkingDirectory") or code_dir, data))
    if not health_url:
        port = env.get("ACR_PORT", "8443")
        scheme = "https" if env.get("ACR_TLS_CERT") else "http"
        bind = env.get("ACR_BIND", "127.0.0.1")
        host = "127.0.0.1" if bind in ("0.0.0.0", "::", "", "127.0.0.1", "localhost") else bind
        health_url = f"{scheme}://{host}:{port}/healthz"
    py = ""
    m = re.search(r"path=(\S+)", props.get("ExecStart", ""))
    if m and not system:
        py = m.group(1)
    dropin = ""
    for dp in props.get("DropInPaths", "").split():
        try:
            if "ACR_BUILD_DATE" in Path(dp).read_text() and dp.startswith("/etc/systemd/system/"):
                dropin = dp
        except OSError:
            pass
    inst = instance or re.sub(r"[^a-z0-9-]", "-", unit[:-len(".service")].lower()).strip("-")[:31] or "acr"
    return _validate(Conf(instance=inst, layout=layout, kind=kind, data_dir=data, code_dir=code_dir, service_user=user, service_unit=unit,
                          health_url=health_url, service_python=py, install_args=os.environ.get("ACR_INSTALL_ARGS", ""),
                          version_dropin=dropin, prefix=code_dir,
                          master_key_file=env.get("ACR_MASTER_KEY_FILE", ""), pubkeys_file=env.get("ACR_UPDATE_PUBKEYS_FILE", "")))


def helper_python(run=None) -> str:
    import subprocess
    run = run or subprocess.run
    for cand in (sys.executable, "/usr/bin/python3"):
        if not cand or not trusted_path(cand):
            continue
        r = run([cand, "-I", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"], capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            return cand
    raise HelperError("no root-owned Python 3.11+ found for the helper")


def enable(instance=None, unit=None, health_url=None, from_dir=None, out=print, run=None) -> int:
    import subprocess
    run = run or subprocess.run
    if os.name == "nt":
        out("The GUI install helper is Linux/systemd only. On Windows keep using an elevated `acr update` (docs/UPDATING.md).")
        return 2
    if os.geteuid() != 0:
        out("run as root: sudo acr update --enable-gui-install"); return 2
    if U.detect_kind() == "container":
        out("container install: update the image tag instead (docs/UPDATING.md)"); return 3
    c = detect_conf(instance, unit, health_url, run)
    cur = installed_version(c.code_dir)
    if c.layout == "system":
        files = modules_from_dir(Path(c.code_dir) / "app")
        source = f"{c.code_dir}/app (root-owned)"
    else:
        # the checkout is writable by the service user: take the helper code from the SIGNED release of the installed version
        up = U.Updater(cfg=None, kind="checkout", log=lambda *_: None)
        if from_dir:
            f = up.verify_dir(Path(from_dir))
        else:
            rels = U.list_releases()
            rel = next((r for r in rels if T.parse_version(r["version"]) == T.parse_version(cur)), None)
            if not rel:
                out(f"no published release {cur}: download it and pass --from DIR"); return 2
            tmp = Path(STATE_ROOT / c.instance / "enable")
            shutil.rmtree(tmp, ignore_errors=True)
            f = up.fetch_release(rel, tmp)
        if T.parse_version(f.version) != T.parse_version(cur):
            out(f"the verified release is {f.version} but {cur} is installed"); return 2
        files = modules_from_tarball(f.artifact)
        if files["install_helper.py"] != Path(c.code_dir, "app", "install_helper.py").read_bytes():
            out("warning: the checkout's install_helper.py differs from the signed release; the signed copy is used")
        source = f"signed release {f.version} ({f.key_id})"
    py = helper_python(run)
    install_helper_code(c.instance, files)
    CONF_DIR.mkdir(parents=True, exist_ok=True); os.chmod(CONF_DIR, 0o755)
    conf_p = CONF_DIR / f"{c.instance}.env"
    conf_p.write_text(c.dump()); os.chmod(conf_p, 0o644)
    S = State(c.state_dir)
    st = S.status()
    st.setdefault("installed", cur)
    if T.newer(cur, st["installed"]):
        st["installed"] = cur
    S.save_status(st)
    (Path(c.state_dir) / "helper.json").write_text(json.dumps({"instance": c.instance, "enabled": True, "kind": c.kind,
                                                              "layout": c.layout, "data_dir": c.data_dir,
                                                              "service_unit": c.service_unit, "enabled_at": int(time.time())}))
    os.chmod(Path(c.state_dir) / "helper.json", 0o644)
    import pwd
    pw = pwd.getpwnam(c.service_user)
    sp = spool_dir(c.data_dir)
    if not sp.exists():
        run(["runuser", "-u", c.service_user, "--", "mkdir", "-m", "700", str(sp)], capture_output=True, text=True, timeout=30)
    if not sp.is_dir() or os.lstat(sp).st_uid != pw.pw_uid:
        out(f"{sp} must be a directory owned by {c.service_user}"); return 2
    for name, body in unit_files(c, py).items():
        p = Path("/etc/systemd/system") / name
        p.write_text(body); os.chmod(p, 0o644)
    base = f"acr-update-helper-{c.instance}"
    for cmd in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", f"{base}.path"], ["systemctl", "enable", f"{base}.service"],
                ["systemctl", "disable", f"{base}.timer"]):  # the timer is started by the helper only while scheduled
        r = run(cmd, capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            out(f"{' '.join(cmd)} failed: {(r.stderr or '')[-300:]}"); return 1
    S.event("enabled", version=cur, unit=c.service_unit, layout=c.layout, source=source)
    out(f"GUI install enabled for {c.service_unit} ({c.layout}, {c.kind}); helper {base}; installed {cur}.")
    out(f"Helper code from {source}; settings {conf_p}; state {c.state_dir}.")
    out("Admins now see an Install button on About & updates after Download and verify. Disable: sudo acr update --disable-gui-install")
    return 0


def disable(instance=None, out=print, run=None) -> int:
    import subprocess
    run = run or subprocess.run
    if os.name == "nt" or os.geteuid() != 0:
        out("run as root: sudo acr update --disable-gui-install"); return 2
    insts = [instance] if instance else [p.stem for p in CONF_DIR.glob("*.env")]
    if not insts:
        out("the GUI install helper is not enabled"); return 0
    for i in insts:
        if not INSTANCE.fullmatch(i or ""):
            continue
        base = f"acr-update-helper-{i}"
        run(["systemctl", "disable", "--now", f"{base}.path", f"{base}.timer", f"{base}.service"], capture_output=True, text=True, timeout=60)
        for ext in ("service", "path", "timer"):
            Path(f"/etc/systemd/system/{base}.{ext}").unlink(missing_ok=True)
        run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=60)
        (CONF_DIR / f"{i}.env").unlink(missing_ok=True)
        shutil.rmtree(HELPER_ROOT / i, ignore_errors=True)
        sd = STATE_ROOT / i
        if (sd / "helper.json").exists():
            State(sd).event("disabled")
            (sd / "helper.json").unlink()
        out(f"GUI install disabled for {i} (history kept in {sd}).")
    return 0


def status_cmd(out=print) -> int:
    confs = list(CONF_DIR.glob("*.env"))
    if not confs:
        out("GUI install helper: not enabled (enable once with: sudo acr update --enable-gui-install)"); return 0
    for p in confs:
        try:
            c = parse_conf(p.read_text())
        except HelperError as e:
            out(f"{p}: {e}"); continue
        st = read_status(c.state_dir)
        out(json.dumps({"instance": c.instance, "unit": c.service_unit, "layout": c.layout, "state": st.get("state", "idle"),
                        "pending": st.get("pending"), "last": st.get("last"), "installed": st.get("installed")}, indent=1))
    return 0


def main(argv) -> int:
    """Entry point of the root-owned copy: run <instance>."""
    if len(argv) != 2 or argv[0] != "run" or not INSTANCE.fullmatch(argv[1]):
        print("usage: run.py run <instance>", file=sys.stderr); return 2
    if os.geteuid() != 0:
        print("the install helper runs as root (systemd)", file=sys.stderr); return 2
    conf_p = CONF_DIR / f"{argv[1]}.env"
    if not trusted_path(conf_p) or not trusted_path(helper_dir(argv[1]) / "app" / "install_helper.py"):
        print("helper config or code is not root-owned and protected: refusing", file=sys.stderr); return 2
    try:
        c = parse_conf(conf_p.read_text())
    except HelperError as e:
        print(f"bad helper config: {e}", file=sys.stderr); return 2
    _clean_env(c)
    os.umask(0o077)
    import ssl, subprocess, urllib.request  # noqa: F401  (imported before the code dir changes under us)
    tname = f"acr-update-helper-{c.instance}.timer"

    def timer(on):
        active = subprocess.run(["systemctl", "is-active", "--quiet", tname], timeout=30).returncode == 0
        if on != active:
            subprocess.run(["systemctl", "start" if on else "stop", "--no-block", tname], capture_output=True, timeout=30)
    res = run(c, timer=timer)
    print(json.dumps({k: v for k, v in res.items() if k in ("status", "from", "to", "error", "backup")}, default=str))
    return 0 if res.get("status") in ("idle", "scheduled", "cancelled", "updated", "busy") else 1
