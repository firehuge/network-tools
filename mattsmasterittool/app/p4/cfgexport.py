"""Off-box config backup export (0.33.0): FTP / FTPS, Git and SFTP destinations (admins only).

Each manual "Sync now" (or an opt-in per-destination schedule, OFF by default) exports the latest stored config of every device to
  <base_prefix>/<site>/<vendor>/<device>/<YYYY>/<MM>/<DD>/<device>_<YYYYmmdd-HHMMSS>_v<version>.<ext>
plus <base_prefix>/<site>/<vendor>/<device>/latest.<ext>, so a Git destination's history tracks every config change of latest.<ext>.
Every path segment is sanitized (no '..', no leading '/', only [A-Za-z0-9._-]). A per-destination SHA-256 state table skips unchanged
devices, so a repeat sync uploads nothing and creates no empty Git commit.

Secrets (FTP/SFTP password, Git token, SSH private key) are encrypted with cloud.enc and never shown again. Git credentials reach git
only through a temporary GIT_ASKPASS helper / GIT_SSH_COMMAND key file (0600 / 0700 temp dir, removed right after); the remote URL is
never stored in .git/config and every error is redacted before it reaches the UI, the run history or the audit log.
Schedules never run at startup, are a no-op when disabled and skip missed windows (same rules as Master CMDB Sync)."""
import base64, hashlib, hmac, io, logging, os, posixpath, re, shutil, socket, subprocess, tempfile, threading, time, datetime as dt
from email.utils import formatdate
from urllib.parse import urlparse, quote, parse_qsl
import httpx
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import cloud
from .cfgredact import redact as redact_config

log = logging.getLogger("mmit.cfgexport")
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS cfg_export_dests(id INTEGER PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, enabled INTEGER DEFAULT 1,
  host TEXT, port INTEGER, username TEXT, auth TEXT, secret_enc TEXT, key_enc TEXT, tls_mode TEXT DEFAULT 'explicit', tls_verify INTEGER DEFAULT 1,
  passive INTEGER DEFAULT 1, remote_dir TEXT DEFAULT '', host_fp TEXT, repo_url TEXT, branch TEXT DEFAULT 'main', base_prefix TEXT DEFAULT '',
  author_name TEXT, author_email TEXT, sched_enabled INTEGER DEFAULT 0, sched_mode TEXT DEFAULT 'interval', sched_hours INTEGER DEFAULT 24,
  sched_time TEXT DEFAULT '02:00', sched_last TEXT, sched_enabled_at TEXT, last_test TEXT, last_test_ok INTEGER, last_test_msg TEXT,
  created_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS cfg_export_runs(id INTEGER PRIMARY KEY, dest_id INTEGER, dest_label TEXT, kind TEXT, trigger TEXT, who TEXT, started TEXT,
  finished TEXT, status TEXT DEFAULT 'running', devices INTEGER DEFAULT 0, exported INTEGER DEFAULT 0, unchanged INTEGER DEFAULT 0,
  skipped INTEGER DEFAULT 0, errors INTEGER DEFAULT 0, duration_ms INTEGER, error_summary TEXT, commit_id TEXT);
CREATE INDEX IF NOT EXISTS ix_cfgexp_runs ON cfg_export_runs(dest_id, id);
CREATE TABLE IF NOT EXISTS cfg_export_state(dest_id INTEGER, path TEXT, sha TEXT, version_id INTEGER, ts TEXT, PRIMARY KEY(dest_id, path));
"""
KINDS = {"azure_blob": "Azure Blob Storage", "ftp": "FTP / FTPS", "git": "Git", "s3": "S3 / S3-compatible (AWS, MinIO, GCS)", "sftp": "SFTP"}  # alphabetical
TLS_MODES = {"explicit": "FTPS explicit TLS (recommended)", "plain": "Plain FTP (unencrypted)"}
AUTHS = {"azure_blob": ("sas", "shared_key"), "ftp": ("password",), "git": ("key", "none", "token"), "s3": ("sigv4",), "sftp": ("key", "password")}
INTERVALS = (4, 6, 12, 24)
DEF_PORT = {"ftp": 21, "sftp": 22}
_LOCKS = {}; _LG = threading.Lock()


def migrate():
    """include_secrets: per-destination opt-in (default 0 = redacted exports). Idempotent."""
    from ..db import conn
    with conn() as c:
        if "include_secrets" not in [r[1] for r in c.execute("PRAGMA table_info(cfg_export_dests)")]:
            c.execute("ALTER TABLE cfg_export_dests ADD COLUMN include_secrets INTEGER DEFAULT 0")


def _lock(did):
    with _LG: return _LOCKS.setdefault(did, threading.Lock())


def _data_dir():
    from ..db import DATA_DIR
    return DATA_DIR


def git_dir(did): return os.path.join(_data_dir(), "git-exports", str(int(did)))


# ---------------------------------------------------------------- sanitizing
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def seg(s, fallback="unknown"):
    """One safe path segment: only [A-Za-z0-9._-], no '..' runs, no leading/trailing dots, never empty / '.' / '..'."""
    s = _UNSAFE.sub("_", str(s or "").strip())
    s = re.sub(r"\.{2,}", ".", s).strip("._-")[:80].strip(".")
    return s if s and s not in (".", "..") else fallback


def prefix_parts(p):
    return [seg(x, "_") for x in re.split(r"[\\/]+", str(p or "")) if x.strip() and x.strip() not in (".", "..")][:8]


def remote_base(p):
    """Admin-chosen remote base directory: absolute or relative, '..' and unsafe segments refused."""
    p = str(p or "").strip().replace("\\", "/")
    if not p: return ""
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if any(x == ".." or not re.fullmatch(r"[A-Za-z0-9._ ~@+-]{1,120}", x) for x in parts): raise ValueError("Remote directory has an unsafe segment ('..' or special characters)")
    return ("/" if p.startswith("/") else "") + "/".join(parts)


def _ts(v):
    try: return dt.datetime.fromisoformat(str(v or "")[:19])
    except ValueError: return dt.datetime.now()


def ext_for(body): return "xml" if (body or "").lstrip().startswith("<") else "cfg"


def rel_paths(base, site, vendor, device, ts, vid, body):
    """-> (dated path, latest path), both relative and sanitized."""
    root = prefix_parts(base) + [seg(site, "unassigned-site"), seg(vendor, "unknown-vendor"), seg(device, "device")]
    d = _ts(ts); e = ext_for(body)
    return "/".join(root + [f"{d:%Y}", f"{d:%m}", f"{d:%d}", f"{root[-1]}_{d:%Y%m%d-%H%M%S}_v{int(vid)}.{e}"]), "/".join(root + [f"latest.{e}"])


def redact(msg, secrets=()):
    s = str(msg or "")
    for x in secrets or ():
        if x and len(str(x)) >= 4: s = s.replace(str(x), "***")
    s = re.sub(r"-----BEGIN [A-Z0-9 ]+-----.*?(-----END [A-Z0-9 ]+-----|$)", "[private key removed]", s, flags=re.S)
    s = re.sub(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]+@", r"\1***@", s)
    s = re.sub(r"\b(ghp|gho|ghu|ghs|ghr|github_pat|glpat)[-_][A-Za-z0-9_-]{6,}", "***", s)
    s = re.sub(r"(?i)\b(password|passwd|token|secret|apikey|api_key)\s*[=:]\s*\S+", r"\1=***", s)
    return s.strip()[:500]


# ---------------------------------------------------------------- validation
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:\[\]]{0,252}$")


def check_host(h):
    h = (h or "").strip()
    if not _HOST.match(h) or h.lower() in ("169.254.169.254", "metadata.google.internal"): raise ValueError("Host looks invalid")
    return h


def check_http_url(u, allow_blank=False):
    u = (u or "").strip().rstrip("/")
    if not u:
        if allow_blank: return ""
        raise ValueError("Endpoint URL is required")
    if len(u) > 512 or any(c in u for c in " \t\r\n\x00"): raise ValueError("Endpoint URL contains invalid characters")
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.hostname: raise ValueError("Endpoint URL must be http:// or https://")
    if p.hostname.lower() in ("169.254.169.254", "metadata.google.internal"): raise ValueError("Endpoint host is not allowed")
    if p.username or p.password: raise ValueError("Do not put credentials in the endpoint URL; use the key/token fields")
    return u


def check_bucket(b, label="Bucket"):
    b = (b or "").strip().strip("/")
    if not b or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]", b):
        raise ValueError(f"{label} name must be 3-63 lowercase letters, digits, dots, underscores, or hyphens")
    return b


def check_repo_url(url):
    u = (url or "").strip()
    if not u or u.startswith("-") or any(c.isspace() for c in u): raise ValueError("Repository URL looks invalid")
    m = re.fullmatch(r"([A-Za-z0-9._-]+)@([A-Za-z0-9][A-Za-z0-9.-]*):([^\s]+)", u)
    if m and "://" not in u:
        if m.group(3).startswith("-"): raise ValueError("Repository URL looks invalid")
        return u
    p = urlparse(u)
    if p.scheme == "https":
        if p.username or p.password: raise ValueError("Do not put a username or token in the URL: use the encrypted token field")
        check_host(p.hostname or "")
        return u
    if p.scheme == "ssh":
        if p.password: raise ValueError("Do not put a password in the URL")
        check_host(p.hostname or "")
        return u
    if p.scheme == "file":
        if os.environ.get("ITOPS_EXPORT_ALLOW_FILE") != "1": raise ValueError("file:// repositories are only for local testing")
        if not p.path.startswith("/"): raise ValueError("file:// path must be absolute")
        return u
    raise ValueError("Repository URL must be https://, ssh:// or user@host:path")


def check_branch(b):
    b = (b or "main").strip()
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", b) or b.startswith(("-", "/")) or b.endswith(("/", ".lock")) or ".." in b or "//" in b: raise ValueError("Branch name looks invalid")
    return b


def check_fp(fp):
    fp = (fp or "").strip()
    if not fp: return ""
    if re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}=?", fp): return fp.rstrip("=")
    parts = fp.split()
    if len(parts) >= 3 and parts[1].startswith(("ssh-", "ecdsa-")) and re.fullmatch(r"[A-Za-z0-9+/=]+", parts[2]): return " ".join(parts[:3])
    raise ValueError("Host key must be a SHA256:... fingerprint or a known_hosts line (host keytype base64)")


def public(d):
    """Safe view: never secret values."""
    keep = ("id", "label", "kind", "enabled", "host", "port", "username", "auth", "tls_mode", "tls_verify", "passive", "remote_dir", "host_fp",
            "repo_url", "branch", "base_prefix", "author_name", "author_email", "sched_enabled", "sched_mode", "sched_hours", "sched_time",
            "sched_last", "last_test", "last_test_ok", "last_test_msg", "created_by", "ts", "include_secrets")
    o = {k: d.get(k) for k in keep}
    o["has_secret"] = bool(d.get("secret_enc")); o["has_key"] = bool(d.get("key_enc"))
    return o


def secrets_of(d):
    s = cloud.dec(d["secret_enc"]) if d.get("secret_enc") else {}
    k = cloud.dec(d["key_enc"]) if d.get("key_enc") else {}
    return {"secret": s.get("v") or "", "key": k.get("v") or ""}


# ---------------------------------------------------------------- Git transport
class GitSink:
    def __init__(s, d, sec, rid=0):
        s.d, s.sec, s.rid = d, sec, rid
        s.url = check_repo_url(d["repo_url"]); s.branch = check_branch(d.get("branch"))
        s.wd = git_dir(d["id"]); s.tmp = None; s.env = None; s.changed = 0; s.commit = None

    def _env(s):
        s.tmp = tempfile.mkdtemp(prefix="mmit-git-"); os.chmod(s.tmp, 0o700)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": s.tmp, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "LANG": "C"}
        auth = s.d.get("auth") or "none"
        if auth == "token" and s.sec.get("secret"):
            tf = os.path.join(s.tmp, "t"); uf = os.path.join(s.tmp, "u")
            for p, v in ((tf, s.sec["secret"]), (uf, (s.d.get("username") or "x-access-token"))):
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, v.encode()); os.close(fd)
            ap = os.path.join(s.tmp, "askpass.sh")
            fd = os.open(ap, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
            os.write(fd, ('#!/bin/sh\ncase "$1" in Username*|username*) cat "%s";; *) cat "%s";; esac\n' % (uf, tf)).encode()); os.close(fd)
            env["GIT_ASKPASS"] = ap
        ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-F", "/dev/null"]
        if auth == "key" and s.sec.get("key"):
            kf = os.path.join(s.tmp, "k")
            fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, (s.sec["key"].strip() + "\n").encode()); os.close(fd)
            ssh += ["-i", kf, "-o", "IdentitiesOnly=yes"]
        fp = (s.d.get("host_fp") or "").strip()
        if fp and not fp.startswith("SHA256:"):
            kh = os.path.join(s.tmp, "known_hosts"); open(kh, "w").write(fp + "\n")
            ssh += ["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}"]
        else:
            os.makedirs(os.path.dirname(s.wd), exist_ok=True)
            ssh += ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + os.path.join(os.path.dirname(s.wd), "known_hosts")]
        env["GIT_SSH_COMMAND"] = " ".join(ssh); s.env = env
        return env

    def git(s, *args, cwd=None, check=True, timeout=120):
        p = subprocess.run(["git", "-c", "credential.helper=", "-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null", *args],
                           cwd=cwd or s.wd, env=s.env, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed: " + redact((p.stderr or p.stdout or "").strip()[-300:], [s.sec.get("secret"), s.sec.get("key")]))
        return p

    def test(s):
        s._env()
        try:
            p = s.git("ls-remote", "--heads", "--", s.url, cwd=s.tmp, timeout=60)
            has = any(l.endswith("refs/heads/" + s.branch) for l in p.stdout.splitlines())
            return f"reachable and authenticated; branch '{s.branch}' " + ("exists" if has else "does not exist yet (the first sync creates it)")
        finally: s.close()

    def open(s):
        s._env(); os.makedirs(s.wd, mode=0o700, exist_ok=True)
        if not os.path.isdir(os.path.join(s.wd, ".git")): s.git("init", "-q")
        s.git("symbolic-ref", "HEAD", "refs/heads/" + s.branch)
        f = s.git("fetch", "-q", "--no-tags", "--", s.url, "+refs/heads/" + s.branch, check=False, timeout=300)
        if f.returncode == 0:
            s.git("reset", "-q", "--hard", "FETCH_HEAD"); s.git("clean", "-qfdx")
        else:
            err = (f.stderr or "")
            if "couldn't find remote ref" not in err and "could not find remote ref" not in err.lower():
                raise RuntimeError("git fetch failed: " + redact(err.strip()[-300:], [s.sec.get("secret"), s.sec.get("key")]))
            # empty remote / new branch: start clean from an empty tree
            s.git("read-tree", "--empty", check=False); s.git("clean", "-qfdx")
            if s.git("rev-parse", "-q", "--verify", "HEAD", check=False).returncode == 0: s.git("update-ref", "-d", "HEAD", check=False)

    def same(s, rel, data):
        p = os.path.join(s.wd, *rel.split("/"))
        try: return open(p, "rb").read() == data
        except OSError: return False

    def put(s, rel, data):
        p = os.path.realpath(os.path.join(s.wd, *rel.split("/")))
        if not p.startswith(os.path.realpath(s.wd) + os.sep): raise ValueError("path escapes the repository")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh: fh.write(data)

    def finish(s, n):
        s.git("add", "-A")
        if s.git("diff", "--cached", "--quiet", check=False).returncode == 0: return None
        nm = (s.d.get("author_name") or "MMIT Config Export")[:80]; em = (s.d.get("author_email") or "mmit-export@localhost")[:120]
        s.git("-c", f"user.name={nm}", "-c", f"user.email={em}", "commit", "-q", "-m", f"MMIT config export: {n} device config(s) changed" + (f" (run #{s.rid})" if s.rid else ""))
        s.git("push", "-q", "--", s.url, "HEAD:refs/heads/" + s.branch, timeout=300)
        s.commit = s.git("rev-parse", "--short", "HEAD").stdout.strip()
        return s.commit

    def close(s):
        if s.tmp: shutil.rmtree(s.tmp, ignore_errors=True); s.tmp = None


# ---------------------------------------------------------------- SFTP transport
def load_pkey(text):
    import paramiko
    last = None
    from .. import fips
    for cls in fips.ssh_key_classes(paramiko):
        try: return cls.from_private_key(io.StringIO(text.strip() + "\n"))
        except Exception as e: last = e
    fips.refuse_ed25519_ssh_key(paramiko, text.strip() + "\n")
    raise ValueError("SSH private key could not be read (unencrypted OpenSSH / PEM Ed25519, ECDSA or RSA keys are supported)") from last


def fingerprint(key): return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class SftpSink:
    def __init__(s, d, sec, rid=0):
        s.d, s.sec = d, sec; s.base = remote_base(d.get("remote_dir")); s.t = s.c = None; s.fp = None; s.made = set()

    def open(s):
        import paramiko
        sock = socket.create_connection((check_host(s.d["host"]), int(s.d.get("port") or 22)), timeout=15)
        s.t = paramiko.Transport(sock); s.t.start_client(timeout=15)
        key = s.t.get_remote_server_key(); s.fp = fingerprint(key); want = (s.d.get("host_fp") or "").strip()
        if want:
            okk = (want == s.fp) if want.startswith("SHA256:") else (want.split()[1:3] == [key.get_name(), key.get_base64()])
            if not okk: raise RuntimeError(f"host key mismatch: server presented {s.fp} — not connecting")
        if (s.d.get("auth") or "password") == "key": s.t.auth_publickey(s.d.get("username") or "", load_pkey(s.sec.get("key") or ""))
        else: s.t.auth_password(s.d.get("username") or "", s.sec.get("secret") or "")
        if not s.t.is_authenticated(): raise RuntimeError("authentication failed")
        s.c = paramiko.SFTPClient.from_transport(s.t)

    def _full(s, rel): return posixpath.join(s.base, rel) if s.base else rel

    def _mkdirs(s, d):
        parts, cur = [x for x in d.split("/") if x], ("/" if d.startswith("/") else "")
        for x in parts:
            cur = posixpath.join(cur, x) if cur else x
            if cur in s.made: continue
            try: s.c.stat(cur)
            except IOError: s.c.mkdir(cur)
            s.made.add(cur)

    def test(s):
        try:
            s.open()
            try: s.c.stat(s.base or "."); where = f"remote directory '{s.base or '.'}' exists"
            except IOError: where = f"remote directory '{s.base}' does not exist yet (the first sync creates it)"
            return f"connected and authenticated; host key {s.fp}" + ("" if s.d.get("host_fp") else " (not pinned — paste it into Host key to verify it every time)") + f"; {where}"
        finally: s.close()

    def same(s, rel, data): return False

    def put(s, rel, data):
        full = s._full(rel); s._mkdirs(posixpath.dirname(full)); tmp = full + ".mmit-tmp"
        s.c.putfo(io.BytesIO(data), tmp)
        try: s.c.posix_rename(tmp, full)
        except IOError:
            try: s.c.remove(full)
            except IOError: pass
            s.c.rename(tmp, full)

    def finish(s, n): return None

    def close(s):
        for x in (s.c, s.t):
            try: x and x.close()
            except Exception: pass
        s.c = s.t = None


# ---------------------------------------------------------------- FTPS (Explicit TLS) transport
class _FtpsPermError(RuntimeError):
    """Raised on 5xx permanent FTPS control-channel responses."""


class FtpSink:
    """RFC 4217 Explicit-TLS-only FTPS sink (cleartext plain FTP is disabled for CWE-319)."""

    def __init__(s, d, sec, rid=0):
        s.d, s.sec = d, sec
        s.base = remote_base(d.get("remote_dir"))
        s.f = None
        s._rfile = None
        s._ctx = None
        s._host = ""
        s.made = set()

    def _read_resp(s):
        line = s._rfile.readline()
        if not line:
            raise OSError("FTPS control connection closed unexpectedly")
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        if len(text) < 3 or not text[:3].isdigit():
            raise OSError(f"Malformed FTPS reply: {text[:80]}")
        code = int(text[:3])
        if len(text) > 3 and text[3:4] == "-":
            end_prefix = f"{code} "
            while True:
                nxt = s._rfile.readline()
                if not nxt:
                    break
                nt = nxt.decode("utf-8", errors="replace").rstrip("\r\n")
                text = nt
                if nt.startswith(end_prefix):
                    break
        return code, text

    def _cmd(s, command, ok_codes=(2, 3)):
        if any(ch in command for ch in ("\r", "\n")):
            raise ValueError("Invalid control characters in FTPS command")
        s.f.sendall((command + "\r\n").encode("utf-8"))
        code, text = s._read_resp()
        if (code // 100) not in ok_codes:
            if code // 100 == 5:
                raise _FtpsPermError(text)
            raise OSError(f"FTPS command failed ({code}): {text}")
        return code, text

    def _open_pasv(s):
        _code, text = s._cmd("PASV", ok_codes=(2,))
        m = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", text)
        if not m:
            raise OSError(f"Unable to parse PASV response: {text}")
        p1, p2 = int(m.group(5)), int(m.group(6))
        data_port = (p1 << 8) + p2
        raw = socket.create_connection((s._host, data_port), timeout=20)
        return s._ctx.wrap_socket(raw, server_hostname=s._host)

    def open(s):
        import ssl
        if (s.d.get("tls_mode") or "explicit") != "explicit":
            raise ValueError("Plain unencrypted FTP is disabled for security (CWE-319); use FTPS explicit TLS or SFTP.")
        host, port = check_host(s.d["host"]), int(s.d.get("port") or 21)
        s._host = host
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not s.d.get("tls_verify", 1):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s._ctx = ctx
        raw = socket.create_connection((host, port), timeout=20)
        s.f = raw
        s._rfile = raw.makefile("rb")
        code, text = s._read_resp()
        if code // 100 != 2:
            raise OSError(f"FTPS greeting failed ({code}): {text}")
        s._cmd("AUTH TLS", ok_codes=(2,))
        s._rfile.close()
        s.f = ctx.wrap_socket(raw, server_hostname=host)
        s._rfile = s.f.makefile("rb")
        s._cmd(f"USER {s.d.get('username') or 'anonymous'}", ok_codes=(2, 3))
        s._cmd(f"PASS {s.sec.get('secret') or ''}", ok_codes=(2,))
        s._cmd("PBSZ 0", ok_codes=(2,))
        s._cmd("PROT P", ok_codes=(2,))
        s._cmd("TYPE I", ok_codes=(2,))

    def _full(s, rel): return posixpath.join(s.base, rel) if s.base else rel

    def _mkdirs(s, d):
        cur = "/" if d.startswith("/") else ""
        for x in [x for x in d.split("/") if x]:
            cur = posixpath.join(cur, x) if cur else x
            if cur in s.made: continue
            try: s._cmd(f"MKD {cur}", ok_codes=(2,))
            except _FtpsPermError: pass
            s.made.add(cur)

    def test(s):
        try:
            s.open()
            _c, pwd_text = s._cmd("PWD", ok_codes=(2,))
            m = re.search(r'"([^"]+)"', pwd_text)
            pwd = m.group(1) if m else "/"
            try:
                s._cmd(f"CWD {s.base or pwd}", ok_codes=(2,))
                where = f"remote directory '{s.base or pwd}' exists"
            except _FtpsPermError:
                where = f"remote directory '{s.base}' does not exist yet (the first sync creates it)"
            return f"connected and logged in over FTPS explicit TLS; {where}"
        finally:
            s.close()

    def same(s, rel, data): return False

    def put(s, rel, data):
        full = s._full(rel)
        s._mkdirs(posixpath.dirname(full))
        tmp = full + ".mmit-tmp"
        ds = s._open_pasv()
        try:
            s._cmd(f"STOR {tmp}", ok_codes=(1,))
            ds.sendall(data)
        finally:
            try: ds.close()
            except Exception: pass
        code, text = s._read_resp()
        if code // 100 != 2:
            raise OSError(f"FTPS STOR completion failed ({code}): {text}")
        try: s._cmd(f"DELE {full}", ok_codes=(2,))
        except _FtpsPermError: pass
        s._cmd(f"RNFR {tmp}", ok_codes=(3,))
        s._cmd(f"RNTO {full}", ok_codes=(2,))

    def finish(s, n): return None

    def close(s):
        if s.f:
            try: s._cmd("QUIT", ok_codes=(2,))
            except Exception: pass
            try:
                if s._rfile: s._rfile.close()
            except Exception: pass
            try: s.f.close()
            except Exception: pass
        s.f = None
        s._rfile = None


# ---------------------------------------------------------------- S3 / S3-compatible (AWS, MinIO, GCS S3-interop, R2)
def _sigv4_headers(method, url, body, access_key, secret_key, region="us-east-1", service="s3", extra_headers=None):
    p = urlparse(url)
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    date_stamp = amz_date[:8]
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    host = p.netloc
    hdrs = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    for k, v in (extra_headers or {}).items():
        hdrs[k.lower()] = str(v).strip()
    signed_keys = sorted(hdrs.keys())
    canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_uri = quote(p.path or "/", safe="/~-._")
    qs_pairs = sorted(parse_qsl(p.query, keep_blank_values=True))
    canonical_qs = "&".join(f"{quote(k, safe='~-._')}={quote(v, safe='~-._')}" for k, v in qs_pairs)
    canonical_req = f"{method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode()).hexdigest()}"
    def _sign(key, msg): return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {k: v for k, v in hdrs.items() if k != "host"}
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    return out


class S3Sink:
    def __init__(s, d, sec, rid=0):
        s.d, s.sec, s.rid = d, sec, rid
        s.region = (d.get("branch") or "us-east-1").strip() or "us-east-1"
        s.bucket = check_bucket(d.get("remote_dir"), "Bucket")
        s.endpoint = check_http_url(d.get("repo_url"), allow_blank=True) or f"https://s3.{s.region}.amazonaws.com"
        s.access_key = (d.get("username") or "").strip()
        s.secret_key = (sec.get("secret") or "").strip()
        if not s.access_key or not s.secret_key:
            raise ValueError("S3 Access Key ID and Secret Access Key are required")
        s.cli = None

    def open(s):
        s.cli = httpx.Client(verify=bool(s.d.get("tls_verify", 1)), timeout=30.0, follow_redirects=False)

    def _obj_url(s, rel):
        key = "/".join(prefix_parts(s.d.get("base_prefix")) + [x for x in (rel or "").split("/") if x and x not in (".", "..")])
        return f"{s.endpoint}/{quote(s.bucket, safe='')}/{quote(key, safe='/~-._')}"

    def test(s):
        try:
            s.open()
            url = f"{s.endpoint}/{quote(s.bucket, safe='')}"
            r = s.cli.head(url, headers=_sigv4_headers("HEAD", url, b"", s.access_key, s.secret_key, s.region))
            if r.status_code in (200, 204):
                return f"connected to S3 bucket '{s.bucket}' at {s.endpoint} (HTTP {r.status_code})"
            if r.status_code in (405, 501):
                qurl = f"{url}?list-type=2&max-keys=1"
                r = s.cli.get(qurl, headers=_sigv4_headers("GET", qurl, b"", s.access_key, s.secret_key, s.region))
                if r.status_code == 200:
                    return f"connected to S3 bucket '{s.bucket}' at {s.endpoint} (HTTP 200)"
            raise RuntimeError(f"S3 bucket check returned HTTP {r.status_code}")
        finally:
            s.close()

    def same(s, rel, data): return False

    def put(s, rel, data):
        url = s._obj_url(rel)
        hdrs = _sigv4_headers("PUT", url, data, s.access_key, s.secret_key, s.region, extra_headers={"content-type": "application/octet-stream"})
        r = s.cli.put(url, content=data, headers=hdrs)
        if r.status_code not in (200, 201, 204):
            raise RuntimeError(f"S3 PUT failed with HTTP {r.status_code}")

    def finish(s, n): return None

    def close(s):
        if s.cli:
            try: s.cli.close()
            except Exception: pass
        s.cli = None


# ---------------------------------------------------------------- Azure Blob Storage / Azurite
def _azure_shared_key_headers(method, url, content_len, account, key_b64, extra_headers=None):
    p = urlparse(url)
    x_date = formatdate(usegmt=True)
    x_ver = "2021-12-02"
    hdrs = {"x-ms-date": x_date, "x-ms-version": x_ver}
    for k, v in (extra_headers or {}).items():
        hdrs[k.lower()] = str(v).strip()
    cl_str = str(content_len) if content_len else ""
    ct_str = hdrs.get("content-type", "")
    x_ms = "".join(f"{k}:{hdrs[k]}\n" for k in sorted(hdrs) if k.startswith("x-ms-"))
    path_part = p.path or "/"
    canon_res = f"/{account}{path_part}"
    qs = sorted(parse_qsl(p.query, keep_blank_values=True))
    if qs:
        canon_res += "".join(f"\n{k.lower()}:{v}" for k, v in qs)
    sts = f"{method}\n\n\n{cl_str}\n\n{ct_str}\n\n\n\n\n\n\n{x_ms}{canon_res}"
    sig = base64.b64encode(hmac.new(base64.b64decode(key_b64), sts.encode("utf-8"), hashlib.sha256).digest()).decode()
    out = dict(hdrs)
    out["Authorization"] = f"SharedKey {account}:{sig}"
    return out


class AzureBlobSink:
    def __init__(s, d, sec, rid=0):
        s.d, s.sec, s.rid = d, sec, rid
        s.container = check_bucket(d.get("remote_dir"), "Container")
        s.endpoint = check_http_url(d.get("repo_url"))
        s.auth = (d.get("auth") or "shared_key").strip()
        s.account = (d.get("username") or "").strip()
        s.secret = (sec.get("secret") or "").strip()
        if not s.secret:
            raise ValueError("Azure account key or SAS token is required")
        if s.auth == "shared_key" and not s.account:
            raise ValueError("Azure storage account name is required for SharedKey auth")
        s.cli = None

    def open(s):
        s.cli = httpx.Client(verify=bool(s.d.get("tls_verify", 1)), timeout=30.0, follow_redirects=False)

    def _req_url_and_headers(s, method, path, query="", content_len=0, extra=None):
        base_url = f"{s.endpoint}/{quote(s.container, safe='')}" + (f"/{quote(path, safe='/~-._')}" if path else "")
        if s.auth == "sas":
            sas = s.secret.lstrip("?")
            qstr = "&".join(x for x in (query, sas) if x)
            url = f"{base_url}?{qstr}" if qstr else base_url
            hdrs = {"x-ms-version": "2021-12-02", "x-ms-date": formatdate(usegmt=True)}
            if extra: hdrs.update(extra)
            return url, hdrs
        url = f"{base_url}?{query}" if query else base_url
        hdrs = _azure_shared_key_headers(method, url, content_len, s.account, s.secret, extra_headers=extra)
        return url, hdrs

    def test(s):
        try:
            s.open()
            url, hdrs = s._req_url_and_headers("GET", "", query="restype=container&comp=metadata")
            r = s.cli.get(url, headers=hdrs)
            if r.status_code == 200:
                return f"connected to Azure Blob container '{s.container}' at {s.endpoint} (HTTP 200)"
            raise RuntimeError(f"Azure container check returned HTTP {r.status_code}")
        finally:
            s.close()

    def same(s, rel, data): return False

    def put(s, rel, data):
        key = "/".join(prefix_parts(s.d.get("base_prefix")) + [x for x in (rel or "").split("/") if x and x not in (".", "..")])
        url, hdrs = s._req_url_and_headers("PUT", key, content_len=len(data), extra={"x-ms-blob-type": "BlockBlob", "content-type": "application/octet-stream"})
        r = s.cli.put(url, content=data, headers=hdrs)
        if r.status_code not in (200, 201):
            raise RuntimeError(f"Azure Blob PUT failed with HTTP {r.status_code}")

    def finish(s, n): return None

    def close(s):
        if s.cli:
            try: s.cli.close()
            except Exception: pass
        s.cli = None


def push_file_to_dest(did: int, rel_path: str, data: bytes) -> str:
    """Upload a single file (such as an MMIT self-backup archive) to an enabled off-box destination."""
    d = q("SELECT * FROM cfg_export_dests WHERE id=?", (int(did),), one=True)
    if not d: raise ValueError("off-box backup destination not found")
    if not d.get("enabled"): raise ValueError("off-box backup destination is disabled")
    if d.get("kind") == "git": raise ValueError("Git destinations are for text device configs; pick S3, Azure Blob, SFTP, or FTPS for self-backups")
    sec = secrets_of(d)
    sink = sink_for(d)
    try:
        sink.open()
        sink.put(rel_path, data)
        return f"pushed to {d['label']} ({d['kind']})"
    except Exception as e:
        raise RuntimeError(redact(f"{type(e).__name__}: {e}", [sec.get("secret"), sec.get("key")])) from e
    finally:
        sink.close()


SINKS = {"azure_blob": AzureBlobSink, "ftp": FtpSink, "git": GitSink, "s3": S3Sink, "sftp": SftpSink}


def sink_for(d, rid=0): return SINKS[d["kind"]](d, secrets_of(d), rid)


# ---------------------------------------------------------------- export run
def collect():
    """Latest stored config per device (demo assets excluded)."""
    rows = q("""SELECT v.id vid, v.asset_id, v.ts, v.sha, v.body, t.vendor, a.name, a.site FROM cfg_versions v
                JOIN (SELECT asset_id, MAX(id) mid FROM cfg_versions GROUP BY asset_id) m ON m.mid=v.id
                JOIN assets a ON a.id=v.asset_id LEFT JOIN cfg_targets t ON t.asset_id=v.asset_id
                WHERE COALESCE(a.demo,0)=0 ORDER BY lower(a.name), v.asset_id""")
    seen = {}
    for r in rows: seen.setdefault((seg(r["site"], "unassigned-site"), seg(r["vendor"], "unknown-vendor"), seg(r["name"], "device")), []).append(r)
    for _k, rs in seen.items():
        if len(rs) > 1:
            for r in rs: r["name"] = f"{r['name']}-{r['asset_id']}"   # same name twice in one site/vendor: keep folders apart
    return rows


def test_dest(did):
    d = q("SELECT * FROM cfg_export_dests WHERE id=?", (did,), one=True)
    if not d: return False, "destination not found"
    sec = {}
    try:
        sec = secrets_of(d); msg = sink_for(d).test(); okk = True
    except Exception as e:
        okk, msg = False, redact(f"{type(e).__name__}: {e}", [sec.get("secret"), sec.get("key")])
    ex("UPDATE cfg_export_dests SET last_test=?, last_test_ok=?, last_test_msg=? WHERE id=?", (now(), 1 if okk else 0, msg[:500], did))
    return okk, msg


def start_run(did, trigger="manual", who="system", wait=False):
    """-> run id, or None if this destination is already exporting."""
    d = q("SELECT * FROM cfg_export_dests WHERE id=?", (did,), one=True)
    if not d: raise ValueError("destination not found")
    lk = _lock(did)
    if not lk.acquire(False): return None
    try: rid = ex("INSERT INTO cfg_export_runs(dest_id,dest_label,kind,trigger,who,started,status) VALUES(?,?,?,?,?,?,'running')", (did, d["label"], d["kind"], trigger, who, now()))
    except Exception: lk.release(); raise
    th = threading.Thread(target=_worker, args=(rid, did, lk), daemon=True, name=f"cfg-export-{rid}"); th.start()
    if wait: th.join()
    return rid


def _worker(rid, did, lk):
    t0 = time.monotonic(); exported = unchanged = skipped = 0; errs = []; commit = None; sec = {}
    try:
        from . import netcfg
        d = q("SELECT * FROM cfg_export_dests WHERE id=?", (did,), one=True)
        sec = secrets_of(d)
        state = {r["path"]: r["sha"] for r in q("SELECT path, sha FROM cfg_export_state WHERE dest_id=?", (did,))}
        items = collect(); work = []
        for r in items:
            body = r["body"] or ""
            if netcfg.incomplete(r["vendor"], body): skipped += 1; continue
            if not d.get("include_secrets"): body = redact_config(body, r["vendor"])   # default: no password hashes, communities or keys leave the box
            data = body.encode("utf-8"); sha = hashlib.sha256(data).hexdigest()
            dated, latest = rel_paths(d.get("base_prefix"), r["site"], r["vendor"], r["name"], r["ts"], r["vid"], body)
            if state.get(latest) == sha: unchanged += 1; continue
            work.append((r, data, sha, dated, latest))
        done = []
        if work:
            sk = sink_for(d, rid)
            try:
                sk.open()
                for r, data, sha, dated, latest in work:
                    try:
                        if sk.same(latest, data): unchanged += 1; done.append((latest, sha, r["vid"])); continue
                        sk.put(dated, data); sk.put(latest, data); exported += 1; done.append((latest, sha, r["vid"]))
                    except Exception as e:
                        errs.append(f"{r['name']}: " + redact(f"{type(e).__name__}: {e}", [sec.get("secret"), sec.get("key")]))
                commit = sk.finish(exported)
            finally: sk.close()
        for latest, sha, vid in done:   # only after the upload / push succeeded
            ex("INSERT INTO cfg_export_state(dest_id,path,sha,version_id,ts) VALUES(?,?,?,?,?) ON CONFLICT(dest_id,path) DO UPDATE SET sha=excluded.sha, version_id=excluded.version_id, ts=excluded.ts",
               (did, latest, sha, vid, now()))
        st = "done" if not errs else ("partial" if exported or unchanged else "failed")
        ex("UPDATE cfg_export_runs SET status=?, finished=?, devices=?, exported=?, unchanged=?, skipped=?, errors=?, duration_ms=?, error_summary=?, commit_id=? WHERE id=?",
           (st, now(), len(items), exported, unchanged, skipped, len(errs), int((time.monotonic() - t0) * 1000), "; ".join(errs)[:1000] or None, commit, rid))
    except Exception as e:
        msg = redact(f"{type(e).__name__}: {e}", [sec.get("secret"), sec.get("key")])
        ex("UPDATE cfg_export_runs SET status='failed', finished=?, exported=0, unchanged=?, skipped=?, errors=?, duration_ms=?, error_summary=? WHERE id=?",
           (now(), unchanged, skipped, max(1, len(errs)), int((time.monotonic() - t0) * 1000), msg, rid))
    finally:
        lk.release()
        try:
            r = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True)
            audit(None, f"config export: run #{rid} dest #{did} {r['status']} exported={r['exported']} unchanged={r['unchanged']} errors={r['errors']}")
        except Exception: pass


# ---------------------------------------------------------------- opt-in schedule (OFF by default)
def _sc(d):
    return {"enabled": bool(d.get("sched_enabled")) and bool(d.get("enabled")), "mode": d.get("sched_mode") or "interval", "hours": int(d.get("sched_hours") or 24),
            "time": d.get("sched_time") or "02:00", "day": "Daily", "sources": ["export"], "last": d.get("sched_last") or "", "enabled_at": d.get("sched_enabled_at") or ""}


def next_run(d, t=None):
    from . import cmdbsync
    return cmdbsync.next_run(_sc(d), t)


def due(d, t=None, started=None):
    from . import cmdbsync
    return cmdbsync.due(_sc(d), t, started)


def tick():
    rows = q("SELECT * FROM cfg_export_dests WHERE sched_enabled=1 AND enabled=1")
    if not rows: return                 # strictly a no-op when every schedule is off
    t = dt.datetime.now()
    for d in rows:
        if due(d, t):
            ex("UPDATE cfg_export_dests SET sched_last=? WHERE id=?", (t.replace(microsecond=0).isoformat(sep=" "), d["id"]))
            rid = start_run(d["id"], "schedule", "schedule")
            audit(None, f"config export: scheduled run #{rid} dest #{d['id']}" if rid else f"config export: scheduled run skipped dest #{d['id']} (already running)")


# ---------------------------------------------------------------- pages
def _admin(u): require(u, "Admin")


def _dest(did):
    d = q("SELECT * FROM cfg_export_dests WHERE id=?", (did,), one=True)
    if not d: raise HTTPException(404, "Export destination not found")
    return d


@router.get("/netcfg/exports", response_class=HTMLResponse)
def page(request: Request, msg: str = "", edit: int = 0, run: int = 0, u=Depends(user)):
    _admin(u)
    ds = [public(d) for d in q("SELECT * FROM cfg_export_dests ORDER BY lower(label)")]
    for d in ds:
        nr = next_run(d) if d["sched_enabled"] else None
        d["next_run"] = nr.isoformat(sep=" ") if nr else "Disabled"
        d["busy"] = _lock(d["id"]).locked()
    ed = next((d for d in ds if d["id"] == edit), None)
    runs = q("SELECT * FROM cfg_export_runs ORDER BY id DESC LIMIT 30")
    devices = q("SELECT COUNT(DISTINCT asset_id) n FROM cfg_versions", one=True)["n"]
    return render(request, "cfg_exports.html", u, msg=msg, dests=ds, ed=ed, runs=runs, kinds=KINDS, tls_modes=TLS_MODES, intervals=INTERVALS,
                  devices=devices, running=any(r["status"] == "running" for r in runs), cur=run)


def _form_dest(f, old=None):
    kind = (f.get("kind") or (old or {}).get("kind") or "").strip()
    if kind not in KINDS: raise ValueError("Pick a destination type: Azure Blob, FTP / FTPS, Git, S3, or SFTP")
    label = (f.get("label") or "").strip()[:80]
    if not label: raise ValueError("Label is required")
    v = {"label": label, "kind": kind, "base_prefix": "/".join(prefix_parts(f.get("base_prefix"))), "include_secrets": 1 if f.get("include_secrets") == "1" else 0}
    auth = (f.get("auth") or AUTHS[kind][-1 if kind == "sftp" else 0]).strip()
    if kind == "ftp": auth = "password"
    if auth not in AUTHS[kind]: raise ValueError("Pick a supported authentication method")
    v["auth"] = auth
    if kind in ("ftp", "sftp"):
        v["host"] = check_host(f.get("host"))
        p = (f.get("port") or "").strip(); v["port"] = int(p) if p.isdigit() and 0 < int(p) < 65536 else DEF_PORT[kind]
        v["username"] = (f.get("username") or "").strip()[:120]
        if not v["username"]: raise ValueError("Username is required")
        v["remote_dir"] = remote_base(f.get("remote_dir"))
    if kind == "ftp":
        tm = f.get("tls_mode") or "explicit"; v["tls_mode"] = tm if tm in TLS_MODES else "explicit"
        v["passive"] = 1 if f.get("passive") == "1" else 0; v["tls_verify"] = 1 if f.get("tls_verify") == "1" else 0
    if kind == "sftp": v["host_fp"] = check_fp(f.get("host_fp"))
    if kind == "git":
        v["repo_url"] = check_repo_url(f.get("repo_url")); v["branch"] = check_branch(f.get("branch"))
        v["username"] = (f.get("username") or "").strip()[:120]; v["host_fp"] = check_fp(f.get("host_fp"))
        v["author_name"] = (f.get("author_name") or "MMIT Config Export").strip()[:80]
        em = (f.get("author_email") or "mmit-export@localhost").strip()[:120]
        if not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", em): raise ValueError("Commit author email looks invalid")
        v["author_email"] = em
    if kind == "s3":
        v["repo_url"] = check_http_url(f.get("repo_url"), allow_blank=True)
        v["remote_dir"] = check_bucket(f.get("remote_dir"), "Bucket")
        reg = (f.get("branch") or "us-east-1").strip()
        if not re.fullmatch(r"[a-z0-9-]+", reg): raise ValueError("S3 region looks invalid")
        v["branch"] = reg
        v["username"] = (f.get("username") or "").strip()[:120]
        if not v["username"]: raise ValueError("S3 Access Key ID is required")
        v["tls_verify"] = 1 if f.get("tls_verify", "1") == "1" else 0
    if kind == "azure_blob":
        v["repo_url"] = check_http_url(f.get("repo_url"))
        v["remote_dir"] = check_bucket(f.get("remote_dir"), "Container")
        v["username"] = (f.get("username") or "").strip()[:120]
        if auth == "shared_key" and not v["username"]: raise ValueError("Azure Storage Account name is required for SharedKey")
        v["tls_verify"] = 1 if f.get("tls_verify", "1") == "1" else 0
    sec = (f.get("secret") or "").strip(); key = (f.get("ssh_key") or "").strip()
    if sec: v["secret_enc"] = cloud.enc({"v": sec})
    if key:
        if kind in ("sftp",): load_pkey(key)
        if "PRIVATE KEY" not in key: raise ValueError("SSH private key must be a PEM / OpenSSH private key")
        v["key_enc"] = cloud.enc({"v": key})
    have_sec = bool(sec or (old or {}).get("secret_enc")); have_key = bool(key or (old or {}).get("key_enc"))
    if auth in ("password", "token", "sigv4", "shared_key", "sas") and not have_sec: raise ValueError("Enter the secret / key / token")
    if auth == "key" and not have_key: raise ValueError("Paste the SSH private key")
    if old and old.get("kind") != kind: raise ValueError("The type of a saved destination cannot change; add a new destination instead")
    return v


@router.post("/netcfg/exports")
async def create(request: Request, u=Depends(user)):
    _admin(u)
    f = await request.form()
    try: v = _form_dest(f)
    except ValueError as e: return go("/netcfg/exports", str(e))
    v.update(created_by=u["username"], ts=now(), enabled=1, sched_enabled=0)
    did = ex(
        """INSERT INTO cfg_export_dests(
               label, kind, enabled, host, port, username, auth, secret_enc, key_enc,
               tls_mode, tls_verify, passive, remote_dir, host_fp, repo_url, branch,
               base_prefix, author_name, author_email, include_secrets, sched_enabled,
               created_by, ts
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            v.get("label"), v.get("kind"), v.get("enabled", 1), v.get("host"), v.get("port"),
            v.get("username"), v.get("auth"), v.get("secret_enc"), v.get("key_enc"),
            v.get("tls_mode", "explicit"), v.get("tls_verify", 1), v.get("passive", 1),
            v.get("remote_dir", ""), v.get("host_fp"), v.get("repo_url"), v.get("branch", "main"),
            v.get("base_prefix", ""), v.get("author_name"), v.get("author_email"),
            v.get("include_secrets", 0), v.get("sched_enabled", 0), v.get("created_by"), v.get("ts"),
        ),
    )
    audit(u, f"config export: destination #{did} '{v['label']}' ({v['kind']}) created" + (" WITH SECRETS (un-redacted configs)" if v.get("include_secrets") else ""))
    warn = " Plain FTP sends the password and configs unencrypted." if v.get("tls_mode") == "plain" else ""
    return go("/netcfg/exports", f"Destination #{did} saved. Nothing is uploaded until you click Test connection or Sync now (schedule is off).{warn}")


@router.post("/netcfg/exports/{did:int}")
async def update(request: Request, did: int, u=Depends(user)):
    _admin(u); old = _dest(did)
    f = await request.form()
    try: v = _form_dest(f, old)
    except ValueError as e: return go(f"/netcfg/exports?edit={did}", str(e))
    merged = {**old, **v}
    ex(
        """UPDATE cfg_export_dests SET
               label=?, kind=?, host=?, port=?, username=?, auth=?, secret_enc=?, key_enc=?,
               tls_mode=?, tls_verify=?, passive=?, remote_dir=?, host_fp=?, repo_url=?, branch=?,
               base_prefix=?, author_name=?, author_email=?, include_secrets=?
           WHERE id=?""",
        (
            merged.get("label"), merged.get("kind"), merged.get("host"), merged.get("port"),
            merged.get("username"), merged.get("auth"), merged.get("secret_enc"), merged.get("key_enc"),
            merged.get("tls_mode"), merged.get("tls_verify"), merged.get("passive"),
            merged.get("remote_dir"), merged.get("host_fp"), merged.get("repo_url"),
            merged.get("branch"), merged.get("base_prefix"), merged.get("author_name"),
            merged.get("author_email"), merged.get("include_secrets", 0), did,
        ),
    )
    if any(old.get(k) != v.get(k) for k in ("repo_url", "branch", "base_prefix", "host", "port", "remote_dir")):
        ex("DELETE FROM cfg_export_state WHERE dest_id=?", (did,))   # new target: next sync re-exports everything
    audit(u, f"config export: destination #{did} '{v['label']}' updated" + (" (secret replaced)" if "secret_enc" in v or "key_enc" in v else "") + (f" include_secrets {old.get('include_secrets') or 0} -> {v['include_secrets']}" if (old.get("include_secrets") or 0) != v["include_secrets"] else ""))
    return go("/netcfg/exports", f"Destination #{did} updated")


@router.post("/netcfg/exports/{did:int}/test")
def test_route(did: int, u=Depends(user)):
    _admin(u); d = _dest(did)
    okk, msg = test_dest(did)
    audit(u, f"config export: destination #{did} test {'ok' if okk else 'failed'}")
    return go("/netcfg/exports", f"Test {'OK' if okk else 'failed'} — {d['label']}: {msg}")


@router.post("/netcfg/exports/{did:int}/sync")
def sync_route(did: int, u=Depends(user)):
    _admin(u); d = _dest(did)
    if not d["enabled"]: return go("/netcfg/exports", f"{d['label']} is disabled")
    rid = start_run(did, "manual", u["username"])
    if not rid: return go("/netcfg/exports", f"{d['label']} is already exporting")
    audit(u, f"config export: Sync now dest #{did} (run #{rid})")
    return RedirectResponse(f"/netcfg/exports?run={rid}", 303)


@router.post("/netcfg/exports/sync-all")
def sync_all(u=Depends(user)):
    _admin(u)
    ids = [r["id"] for r in q("SELECT id FROM cfg_export_dests WHERE enabled=1 ORDER BY lower(label)")]
    if not ids: return go("/netcfg/exports", "No enabled destinations")
    rids = [r for r in (start_run(i, "manual-all", u["username"]) for i in ids) if r]
    audit(u, f"config export: Sync all enabled destinations ({len(rids)} run(s))")
    return go("/netcfg/exports", f"Started {len(rids)} export run(s)" + (f"; {len(ids) - len(rids)} already running" if len(rids) < len(ids) else ""))


@router.post("/netcfg/exports/{did:int}/schedule")
async def schedule(request: Request, did: int, u=Depends(user)):
    _admin(u); d = _dest(did); f = await request.form()
    en = f.get("enabled") == "1"; mode = f.get("mode") if f.get("mode") in ("interval", "time") else "interval"
    hours = int(f.get("hours")) if str(f.get("hours") or "").isdigit() and int(f.get("hours")) in INTERVALS else 24
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", (f.get("time") or "02:00").strip()); tm = f"{int(m.group(1)):02d}:{m.group(2)}" if m else "02:00"
    ex("UPDATE cfg_export_dests SET sched_enabled=?, sched_mode=?, sched_hours=?, sched_time=?, sched_enabled_at=CASE WHEN ?=1 AND COALESCE(sched_enabled,0)=0 THEN ? ELSE sched_enabled_at END WHERE id=?",
       (1 if en else 0, mode, hours, tm, 1 if en else 0, now(), did))
    nr = next_run(_dest(did))
    audit(u, f"config export: schedule dest #{did} {'ON' if en else 'OFF'} mode={mode} every={hours}h at={tm}")
    return go("/netcfg/exports", f"Schedule for {d['label']}: " + (f"ON, next run {nr.isoformat(sep=' ')}" if en and nr else "OFF"))


@router.post("/netcfg/exports/{did:int}/toggle")
def toggle(did: int, u=Depends(user)):
    _admin(u); d = _dest(did)
    ex("UPDATE cfg_export_dests SET enabled=? WHERE id=?", (0 if d["enabled"] else 1, did))
    audit(u, f"config export: destination #{did} {'disabled' if d['enabled'] else 'enabled'}")
    return go("/netcfg/exports", f"{d['label']} {'disabled' if d['enabled'] else 'enabled'}")


@router.post("/netcfg/exports/{did:int}/delete")
def delete(did: int, u=Depends(user)):
    _admin(u); d = _dest(did)
    if _lock(did).locked(): return go("/netcfg/exports", f"{d['label']} is exporting; delete it after the run finishes")
    ex("DELETE FROM cfg_export_state WHERE dest_id=?", (did,)); ex("DELETE FROM cfg_export_dests WHERE id=?", (did,))
    wd = os.path.realpath(git_dir(did)); root = os.path.realpath(os.path.join(_data_dir(), "git-exports"))
    if wd.startswith(root + os.sep) and os.path.isdir(wd): shutil.rmtree(wd, ignore_errors=True)
    audit(u, f"config export: destination #{did} '{d['label']}' deleted (remote files are left as they are)")
    return go("/netcfg/exports", f"Destination '{d['label']}' deleted. Files already exported to it were not touched.")


@router.get("/netcfg/exports/runs/{rid:int}")
def run_json(rid: int, u=Depends(user)):
    _admin(u)
    r = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404, "no such run")
    return JSONResponse(r)


# ---------------------------------------------------------------------------
# Pillar 75: Automated Config Export Encryption, Destination Health & Backup Freshness Auditor
# ---------------------------------------------------------------------------
def audit_config_export_hygiene(org_id=None) -> dict:
    """Audit config export destination TLS/hostkey security, recent run errors, and freshness."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)

    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    dests = _safe("SELECT id, label, kind, enabled, tls_mode, tls_verify, host_fp FROM cfg_export_dests", ())
    runs = _safe("SELECT id, dest_id, dest_label, status, errors, finished, error_summary FROM cfg_export_runs ORDER BY id DESC LIMIT 200", ())

    findings = []
    score = 100
    enabled_dests = 0

    last_ok_by_dest = {}
    for r in runs:
        did = r.get("dest_id")
        st = (r.get("status") or "").lower()
        errs = int(r.get("errors") or 0)
        if st in ("ok", "success", "completed") and errs == 0 and did not in last_ok_by_dest:
            last_ok_by_dest[did] = r.get("finished") or ""

    for d in dests:
        if not int(d.get("enabled") or 0):
            continue
        enabled_dests += 1
        kind = (d.get("kind") or "").lower()
        if int(d.get("tls_verify") if d.get("tls_verify") is not None else 1) == 0:
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "CFGEXPORT_TLS_VERIFY_DISABLED",
                "destination": d.get("label"),
                "detail": f"Config export destination '{d.get('label')}' has TLS certificate verification disabled.",
                "remediation": "Enable tls_verify=1 to prevent MITM interception of exported device configs.",
            })
        if kind == "ftp" and (d.get("tls_mode") or "").lower() in ("", "none", "off"):
            score -= 15
            findings.append({
                "severity": "high",
                "code": "CFGEXPORT_CLEARTEXT_FTP",
                "destination": d.get("label"),
                "detail": f"Config export destination '{d.get('label')}' uses cleartext FTP without TLS.",
                "remediation": "Switch to SFTP, FTPS (explicit TLS), or Git over HTTPS/SSH.",
            })
        if kind == "sftp" and not (d.get("host_fp") or "").strip():
            score -= 10
            findings.append({
                "severity": "medium",
                "code": "CFGEXPORT_SFTP_UNPINNED_HOSTKEY",
                "destination": d.get("label"),
                "detail": f"SFTP config export destination '{d.get('label')}' has no pinned SSH host key fingerprint.",
                "remediation": "Pin the SFTP server SSH host key fingerprint to prevent MITM.",
            })

        last_ok = (last_ok_by_dest.get(d["id"]) or "").strip()
        if not last_ok:
            score -= 12
            findings.append({
                "severity": "high",
                "code": "CFGEXPORT_NO_SUCCESSFUL_RUN",
                "destination": d.get("label"),
                "detail": f"Enabled config export destination '{d.get('label')}' has no recorded successful backup run.",
                "remediation": "Run and verify an initial config export backup to confirm destination reachability.",
            })
        else:
            try:
                dt = datetime.fromisoformat(last_ok.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_d = (now - dt).days
                if age_d > 14:
                    score -= 12
                    findings.append({
                        "severity": "high",
                        "code": "CFGEXPORT_BACKUP_STALE",
                        "destination": d.get("label"),
                        "detail": f"Last successful config export to '{d.get('label')}' was {age_d}d ago (>14d).",
                        "remediation": "Investigate export schedule and restore automated config backup cadence.",
                    })
            except Exception:
                pass

    failed_runs = 0
    for r in runs[:25]:
        st = (r.get("status") or "").lower()
        errs = int(r.get("errors") or 0)
        if st in ("error", "failed") or errs > 0:
            failed_runs += 1
    if failed_runs > 0:
        score -= min(24, failed_runs * 12)
        findings.append({
            "severity": "high",
            "code": "CFGEXPORT_RECENT_RUN_ERRORS",
            "count": failed_runs,
            "detail": f"{failed_runs} recent config export run(s) recorded errors.",
            "remediation": "Review export run error summaries and fix failing credentials or endpoints.",
        })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["NIST SP 800-53 CP-9", "NIST SP 800-53 CM-3", "CIS Control 11", "SOC 2 A1.2"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "destinations": len(dests),
            "enabled_destinations": enabled_dests,
            "recent_runs": len(runs),
            "recent_failed_runs": failed_runs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/config-export-hygiene-audit")
def api_v1_config_export_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_config_export_hygiene(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# Automated Config Export Encryption & Backup Hygiene Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Destinations:** {s['destinations']} (Enabled: {s['enabled_destinations']}) | **Recent Failed Runs:** {s['recent_failed_runs']}",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
