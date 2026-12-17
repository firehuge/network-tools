"""B-64 Linux: the input bundle (a live pull, a stored tarball or an extracted backup directory) with raw and redacted SHA-256.

Every parser reads files through a Bundle, never from the host. A Bundle holds the handful of configuration files the Linux rules need, keyed by absolute path
('/etc/ssh/sshd_config'), plus the output of a few read-only commands under 'cmd:<name>' keys (a live pull, or a backup made by one).

 raw SHA-256        the tarball bytes (tar), or a manifest of the per-file hashes (directory, live pull): computed on the raw bytes BEFORE redaction.
 redacted SHA-256   the same manifest over the redacted text that every citation and every stored copy uses.
 line numbers       1-based, split on '\n' only (what grep -n and editors show). Redaction is applied line by line, so line numbers never shift.

No network, no AI, no write to the host. Tar members are read in memory and never extracted."""
from __future__ import annotations
import hashlib, os, re, tarfile, io, posixpath, fnmatch, datetime as dt
from ..redact import redact_config

MAX_FILE = 2_000_000
MAX_MEMBERS = 400_000
CMD_PREFIX = "cmd:"
CMD_DIR = "mmit-cmd"      # in a directory or tarball backup, command output is stored as <root>/mmit-cmd/<name>

class Insufficient(Exception):
    """The input cannot be read well enough to decide (never scored as pass)."""

def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8", "replace")).hexdigest()

# Paths a Linux rule can read. A path is collected when it equals an entry or lies under a directory entry ending in '/'.
WANTED_FILES = (
    "/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/etc/sysctl.conf", "/etc/login.defs", "/etc/fstab", "/etc/crypttab", "/etc/selinux/config", "/etc/default/grub",
    "/etc/security/pwquality.conf", "/etc/security/faillock.conf", "/etc/security/pwhistory.conf", "/etc/security/limits.conf", "/etc/audit/auditd.conf", "/etc/audit/audit.rules",
    "/etc/crypto-policies/config", "/etc/libuser.conf", "/etc/issue", "/etc/issue.net", "/etc/motd", "/etc/bashrc", "/etc/profile", "/etc/csh.cshrc", "/etc/authselect/authselect.conf",
    "/etc/os-release", "/etc/redhat-release", "/etc/system-fips", "/etc/systemd/coredump.conf", "/etc/pam.conf", "/etc/nsswitch.conf", "/etc/hostname")
WANTED_DIRS = (
    "/etc/ssh/sshd_config.d/", "/etc/ssh/ssh_config.d/", "/etc/sysctl.d/", "/run/sysctl.d/", "/usr/local/lib/sysctl.d/", "/usr/lib/sysctl.d/", "/lib/sysctl.d/",
    "/etc/pam.d/", "/etc/security/pwquality.conf.d/", "/etc/security/limits.d/", "/etc/audit/rules.d/", "/etc/crypto-policies/state/", "/etc/crypto-policies/back-ends/",
    "/etc/profile.d/", "/etc/systemd/coredump.conf.d/", "/boot/loader/entries/", "/etc/systemd/system/", "/usr/lib/systemd/system/", "/usr/share/crypto-policies/")
# directories whose entries matter only as symlinks (service enablement, back-ends); regular files there are skipped to keep a backup small
LINK_ONLY_DIRS = ("/etc/systemd/system/", "/usr/lib/systemd/system/", "/usr/share/crypto-policies/")
# command output that is NOT redacted (no secrets; keeps key=... audit fields intact)
NO_REDACT_PREFIX = ("/etc/audit/", CMD_PREFIX)

def wanted(path, is_link=False):
    p = path
    if p in WANTED_FILES: return True
    for d in WANTED_DIRS:
        if p.startswith(d):
            if d in LINK_ONLY_DIRS:
                if not is_link: return False
                if d == "/usr/lib/systemd/system/": return ".wants/" in p or p.endswith(".wants")
                if d == "/usr/share/crypto-policies/": return False
            return True
    return False

class Entry:
    __slots__ = ("path", "kind", "raw_sha", "text", "target", "size", "red_sha")
    def __init__(self, path, kind, raw=None, target=None):
        self.path, self.kind, self.target = path, kind, target       # kind: file | link | denied
        self.size = len(raw) if raw is not None else 0
        self.raw_sha = sha(raw) if raw is not None else None
        if raw is not None:
            t = raw.decode("utf-8", "replace")
            lines = t.split("\n")
            if lines and lines[-1] == "": lines.pop()
            lines = [l.rstrip("\r") for l in lines]
            if not path.startswith(NO_REDACT_PREFIX): lines = [redact_config(l) for l in lines]
            self.text = lines
            self.red_sha = sha("\n".join(lines) + "\n")
        else:
            self.text, self.red_sha = None, None

def _norm(p):
    p = posixpath.normpath("/" + p.lstrip("/"))
    return p

class Bundle:
    def __init__(self, entries, source_kind, raw_sha=None, artifact_id=None, collected_at=None, name=""):
        self.entries = {e.path: e for e in entries}
        self.source_kind, self.artifact_id, self.collected_at, self.name = source_kind, artifact_id, collected_at, name
        man = lambda f: sha("".join(f"{f(e)}  {e.path}\n" for e in sorted(self.entries.values(), key=lambda e: e.path)))
        self.raw_sha = raw_sha or man(lambda e: e.raw_sha or ("link:" + (e.target or "")) if e.kind != "denied" else "denied")
        self.redacted_sha = man(lambda e: e.red_sha or ("link:" + (e.target or "")) if e.kind != "denied" else "denied")

    # ---- reading
    def get(self, path): return self.entries.get(_norm(path))
    def has(self, path): return _norm(path) in self.entries
    def resolve(self, path, depth=0):
        """Follow symlinks inside the bundle. Returns the Entry of a regular file, or None (absent, dangling or unreadable)."""
        e = self.entries.get(_norm(path))
        for _ in range(10):
            if e is None or e.kind != "link": break
            t = e.target if e.target.startswith("/") else posixpath.join(posixpath.dirname(e.path), e.target)
            e = self.entries.get(_norm(t))
        return e if e is not None and e.kind == "file" else None
    def lines(self, path):
        """[(line_no, text)] of a regular file (following links), or None when it is not in the bundle."""
        e = self.resolve(path)
        return None if e is None else [(i, t) for i, t in enumerate(e.text, 1)]
    def file_of(self, path):
        e = self.resolve(path); return e.path if e else None
    def denied(self, path):
        e = self.entries.get(_norm(path)); return bool(e and e.kind == "denied")
    def listdir(self, d):
        """Sorted base names of entries directly under directory d (regular files, links and denied)."""
        d = _norm(d).rstrip("/") + "/"
        return sorted({p[len(d):].split("/", 1)[0] for p in self.entries if p.startswith(d)})
    def paths(self, prefix="/"): return sorted(p for p in self.entries if p.startswith(prefix))
    def any_under(self, prefix): return any(p.startswith(prefix) for p in self.entries)
    def cmd(self, name):
        e = self.entries.get(CMD_PREFIX + name); return None if e is None or e.kind != "file" else [(i, t) for i, t in enumerate(e.text, 1)]
    def line_text(self, path, n):
        e = self.resolve(path) or self.entries.get(CMD_PREFIX + path.replace(CMD_PREFIX, "")) or self.entries.get(path)
        return e.text[n - 1] if e is not None and e.text and 1 <= n <= len(e.text) else None
    def real_path(self, path):
        e = self.resolve(path) or self.entries.get(path); return e.path if e else path
    def file_sha(self, path):
        e = self.resolve(path) or self.entries.get(path); return (e.raw_sha, e.red_sha) if e is not None else (None, None)

    def artifact(self):
        return {"id": self.artifact_id, "name": self.name, "sha256": self.raw_sha, "redacted_sha256": self.redacted_sha, "collected_at": self.collected_at,
                "source_kind": self.source_kind, "files": len(self.entries)}

# ---------------------------------------------------------------- loaders
def _member(n):
    """Archive member name without a leading './' or '/'."""
    while n.startswith("./"): n = n[2:]
    return n.lstrip("/")

def _strip_root(names):
    """Common leading directory of an archive (e.g. 'host-backup/etc/...'): the prefix to drop, or '' when the archive already starts at the filesystem root."""
    names = [x for x in (_member(n) for n in names) if x and x != "."]
    tops = {n.split("/", 1)[0] for n in names}
    if tops & {"etc", "usr", "boot", "run", "var", CMD_DIR}: return ""
    return tops.pop() + "/" if len(tops) == 1 else ""

def _cmd_path(p):
    m = re.match(r"^" + re.escape(CMD_DIR) + r"/(.+)$", p.lstrip("/"))
    return CMD_PREFIX + m.group(1) if m else None

def from_tar(path_or_bytes, collected_at=None, artifact_id=None, name=None):
    """A stored backup: .tar, .tar.gz, .tgz, .tar.xz (also a file object). The raw SHA-256 is the hash of the archive bytes."""
    h = hashlib.sha256()
    class _H(io.RawIOBase):
        def __init__(s, f): s.f = f
        def readable(s): return True
        def readinto(s, b):
            d = s.f.read(len(b)); b[:len(d)] = d; h.update(d); return len(d)
    if isinstance(path_or_bytes, (bytes, bytearray)): f, nm = io.BytesIO(bytes(path_or_bytes)), name or "backup.tar"
    else: f, nm = open(path_or_bytes, "rb"), name or os.path.basename(str(path_or_bytes))
    try:
        # two passes over the file are avoided: the tar is read as a stream, hashing every byte that goes through
        try: tf = tarfile.open(fileobj=io.BufferedReader(_H(f), 1 << 20), mode="r|*")
        except (tarfile.TarError, EOFError, OSError) as e: raise Insufficient(f"not a readable tar archive: {type(e).__name__}")
        members, entries = 0, []
        try:
            members_all = []
            strip = None; pending = []
            for m in tf:
                members += 1
                if members > MAX_MEMBERS: raise Insufficient("archive has too many members")
                raw = None
                nmz = m.name
                if m.isfile() and m.size <= MAX_FILE and (_cmd_path("/" + _member(nmz)) is not None or _maybe_wanted(nmz)): raw = tf.extractfile(m).read()
                elif m.issym(): raw = None
                elif not m.isfile(): pass
                pending.append((nmz, m, raw))
            tf.close()
        except (tarfile.TarError, EOFError, OSError) as e:
            raise Insufficient(f"truncated or corrupt tar archive: {type(e).__name__}")
        while f.read(1 << 20): pass
        strip = _strip_root([n for n, _, _ in pending])
        for nmz, m, raw in pending:
            n = _member(nmz)
            if n == ".": n = ""
            if strip and n.startswith(strip): n = n[len(strip):]
            if not n: continue
            ap = "/" + n
            cp = _cmd_path(ap)
            if cp is not None:
                if raw is not None: entries.append(Entry(cp, "file", raw))
            elif m.issym():
                if wanted(_norm(ap), True): entries.append(Entry(_norm(ap), "link", target=m.linkname))
            elif raw is not None and wanted(_norm(ap), False): entries.append(Entry(_norm(ap), "file", raw))
        if not entries: raise Insufficient("the archive holds none of the configuration files the Linux rules read")
        return Bundle(entries, "backup", h.hexdigest(), artifact_id, collected_at, nm)
    finally:
        if not isinstance(path_or_bytes, (bytes, bytearray)): f.close()

def _maybe_wanted(name):
    n = "/" + _member(name)
    # unknown archive root: test every suffix that starts at a known top-level directory
    parts = n.split("/")
    for i in range(1, min(len(parts), 4)):
        p = "/" + "/".join(parts[i:])
        if wanted(p, False) or wanted(p, True): return True
    return False

def from_dir(root, collected_at=None, artifact_id=None, name=None):
    """An extracted backup (a directory that holds etc/, usr/, ...) or a directory of exported files. Symlinks are recorded, not followed outside the tree."""
    root = os.path.abspath(root); entries = []
    if not os.path.isdir(root): raise Insufficient("not a directory")
    for dp, dns, fns in os.walk(root, followlinks=False):
        for fn in sorted(dns + fns):
            full = os.path.join(dp, fn); rel = "/" + os.path.relpath(full, root).replace(os.sep, "/")
            cp = _cmd_path(rel)
            if os.path.islink(full):
                if wanted(rel, True): entries.append(Entry(rel, "link", target=os.readlink(full)))
            elif os.path.isfile(full) and (cp or wanted(rel, False)):
                try:
                    if os.path.getsize(full) > MAX_FILE: continue
                    raw = open(full, "rb").read()
                except OSError: entries.append(Entry(cp or rel, "denied")); continue
                entries.append(Entry(cp or rel, "file", raw))
    if not entries: raise Insufficient("the directory holds none of the configuration files the Linux rules read")
    return Bundle(entries, "dir", None, artifact_id, collected_at, name or os.path.basename(root))

def from_path(path, **kw):
    if os.path.isdir(path): return from_dir(path, **kw)
    return from_tar(path, **kw)

# ---------------------------------------------------------------- live pull (read-only; every command is a constant)
LIVE_COMMANDS = (   # (name, shell command); sudo prefix is added by the caller when the credential has sudo
    ("sysctl-a", "sysctl -a 2>/dev/null"),
    ("sshd-T", "sshd -T 2>/dev/null"),
    ("systemctl-list-unit-files", "systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null"),
    ("auditctl-l", "auditctl -l 2>/dev/null"),
    ("auditctl-s", "auditctl -s 2>/dev/null"),
    ("findmnt", "findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS 2>/dev/null"),
    ("getenforce", "getenforce 2>/dev/null"),
    ("uname-m", "uname -m 2>/dev/null"),
    ("crypto-policies-show", "update-crypto-policies --show 2>/dev/null"),
)
_LIVE_GLOBS = tuple(WANTED_FILES) + tuple(d + "*" for d in WANTED_DIRS if d not in LINK_ONLY_DIRS)
_LIVE_LINK_GLOBS = ("/etc/systemd/system/*", "/etc/systemd/system/*/*", "/usr/lib/systemd/system/*.wants/*", "/etc/crypto-policies/back-ends/*")

def live_command(sudo=""):
    """The single-line read-only shell command that prints every wanted file in one framed stream.
    Frame:  @@MMIT F <bytes> <path> / <bytes of content> / newline   |  @@MMIT L <target> <path>   |  @@MMIT U <path> (exists, unreadable)  |  @@MMIT C <bytes> <name>"""
    f = ('mf() { if [ -L "$1" ]; then printf "@@MMIT L %s %s\\n" "$(readlink "$1")" "$1"; elif [ -f "$1" ]; then if [ -r "$1" ]; then printf "@@MMIT F %s %s\\n" "$(wc -c < "$1")" "$1"; cat "$1"; printf "\\n"; '
         'else printf "@@MMIT U %s\\n" "$1"; fi; fi; }; ')
    parts = [f, "for p in " + " ".join(_LIVE_GLOBS) + "; do mf \"$p\"; done; ",
             "for p in " + " ".join(_LIVE_LINK_GLOBS) + '; do if [ -L "$p" ]; then mf "$p"; fi; done; ']
    for nm, c in LIVE_COMMANDS:
        parts.append(f'o=$({sudo}{c}); printf "@@MMIT C %s %s\\n" "$(printf "%s" "$o" | wc -c)" "{nm}"; printf "%s\\n" "$o"; ')
    return "".join(parts).strip()

def parse_live_stream(out):
    """Parse the framed stream into entries. Raises Insufficient when it is empty or the frames do not add up."""
    b = out.encode("utf-8", "replace") if isinstance(out, str) else out
    i, entries, n = 0, [], len(b)
    while i < n:
        j = b.find(b"\n", i)
        if j < 0: j = n
        head = b[i:j].decode("utf-8", "replace"); i = j + 1
        if not head.startswith("@@MMIT "): continue
        kind, _, rest = head[7:].partition(" ")
        if kind == "L":
            tgt, _, p = rest.partition(" "); entries.append(Entry(_norm(p), "link", target=tgt)) if wanted(_norm(p), True) else None
        elif kind == "U": entries.append(Entry(_norm(rest), "denied"))
        elif kind in ("F", "C"):
            size, _, p = rest.partition(" ")
            try: size = int(size)
            except ValueError: raise Insufficient("live stream frame is malformed")
            data = b[i:i + size]
            if len(data) != size: raise Insufficient(f"live stream ended inside {p}")
            i += size + 1
            if kind == "F": entries.append(Entry(_norm(p), "file", data))
            elif data.strip() or True: entries.append(Entry(CMD_PREFIX + p, "file", data))
    if not any(e.kind == "file" for e in entries): raise Insufficient("the live pull returned no configuration files")
    return entries

def from_live(runner, sudo="", collected_at=None, artifact_id=None, name="live pull"):
    """runner(cmd) -> (rc, stdout, stderr), the same shape linux_evidence uses. One read-only command, no write, nothing interpolated."""
    cmd = live_command(sudo)
    rc, out, err = runner(cmd)
    entries = parse_live_stream(out or "")
    entries = [e for e in entries if not (e.path.startswith(CMD_PREFIX) and e.size == 0)]   # a command that printed nothing (not installed, or no privilege) is absent
    return Bundle(entries, "live", None, artifact_id, collected_at or dt.datetime.now().astimezone().isoformat(timespec="seconds"), name)
