"""B-64 Windows: the input bundle (a directory, a zip / tar backup, or one live pull) with raw and redacted SHA-256.

A bundle holds the exports of one Windows host. Every file has a role, taken from its name (the collector writes these names, hand-made exports work too):
  secedit.inf  auditpol.csv  gpresult.xml  reg/*.reg  firewall.txt  firewall-rules.csv  bitlocker-status.txt  bitlocker.txt  defender-preferences.txt  defender-status.txt
  features.csv  services.csv  laps.txt  local-users.csv  local-groups.csv  os.txt  tpm.txt  secureboot.txt  volumes.csv  reg/index.txt  collector.txt

 raw SHA-256        the archive bytes (zip / tar), or a manifest of the per-file hashes (directory, live pull), computed BEFORE redaction.
 redacted SHA-256   the same manifest over the redacted text that every citation and every stored copy uses.
 line numbers       1-based, split on newline only, the same in the raw and the redacted text.
Archive members are read in memory and never extracted; member names with '..' or absolute paths are refused. Nothing here opens a socket or runs a command."""
from __future__ import annotations
import base64, datetime as dt, hashlib, io, os, posixpath, re, tarfile, zipfile
from . import parse as P

MAX_FILE = 24_000_000
MAX_TOTAL = 160_000_000
MAX_MEMBERS = 20_000
SCRIPT = os.path.join(os.path.dirname(__file__), "Collect-MmitWindowsEvidence.ps1")

class Insufficient(Exception):
    """The input cannot be read well enough to decide (never scored as pass)."""

def sha(b): return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8", "replace")).hexdigest()

ROLES = (   # (role, regex on the lower-case file name, parser family used for redaction)
    ("regindex", r"(^|/)reg/index\.txt$", "kv"), ("reg", r"\.reg$", "reg"), ("inf", r"secedit[^/]*\.(inf|txt)$|\.inf$", "kv"), ("auditpol", r"auditpol[^/]*\.(csv|txt)$", "csv"),
    ("gpresult", r"gpresult[^/]*\.xml$", "xml"), ("fwrules", r"firewall-?rules[^/]*\.csv$", "csv"), ("firewall", r"(^|/)(firewall|netfirewallprofile)[^/]*\.txt$", "kv"),
    ("bde", r"(manage-?bde|bitlocker-status|bdestatus)[^/]*\.txt$", "bde"), ("bitlocker", r"bitlocker[^/]*\.txt$", "kv"), ("defender_status", r"(mpcomputerstatus|defender-status)[^/]*\.txt$", "kv"),
    ("defender_pref", r"(mppreference|defender-pref)[^/]*\.txt$", "kv"), ("features", r"features?[^/]*\.csv$", "csv"), ("services", r"services?[^/]*\.csv$", "csv"),
    ("laps", r"laps[^/]*\.txt$", "kv"), ("users", r"local-?users?[^/]*\.csv$", "csv"), ("groups", r"local-?groups?[^/]*\.csv$", "csv"), ("os", r"(^|/)(os|osinfo|computerinfo)[^/]*\.txt$", "kv"),
    ("tpm", r"(^|/)tpm[^/]*\.txt$", "kv"), ("secureboot", r"secure-?boot[^/]*\.txt$", "kv"), ("volumes", r"volumes?[^/]*\.csv$", "csv"), ("collector", r"(^|/)collector\.txt$", "kv"), ("collector_errors", r"(^|/)collector-errors\.txt$", "kv"))

def _slurp(path):
    with open(path, "rb") as fh: return fh.read()

def role_of(path):
    p = path.lower()
    for role, rx, fam in ROLES:
        if re.search(rx, p): return role, fam
    return None, None

class Entry:
    __slots__ = ("path", "role", "raw_sha", "text", "size", "red_sha")
    def __init__(self, path, raw):
        self.path = path; self.role, fam = role_of(path); self.size = len(raw); self.raw_sha = sha(raw)
        lines = P.split_lines(P.decode(raw))
        self.text = P.redact_lines(fam or "kv", lines)
        self.red_sha = sha("\n".join(self.text) + "\n")

def _clean(name):
    n = name.replace("\\", "/")
    while n.startswith("./"): n = n[2:]
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"): raise Insufficient("archive member with an unsafe name")
    return n

def _strip_root(names):
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    files_at_top = [n for n in names if "/" not in n]
    if len(tops) == 1 and not files_at_top: return tops.pop() + "/"
    return ""

class Bundle:
    def __init__(self, entries, source_kind, raw_sha=None, artifact_id=None, collected_at=None, name=""):
        self.entries = {e.path: e for e in entries}
        self.source_kind, self.artifact_id, self.name = source_kind, artifact_id, name
        man = lambda f: sha("".join(f"{f(e)}  {e.path}\n" for e in sorted(self.entries.values(), key=lambda e: e.path)))
        self.raw_sha = raw_sha or man(lambda e: e.raw_sha); self.redacted_sha = man(lambda e: e.red_sha)
        self._cache = {}
        self.collected_at = collected_at or self.fact("collector", "collectedat")

    # ---- lookup by role
    def of(self, role): return [e for e in sorted(self.entries.values(), key=lambda e: e.path) if e.role == role]
    def first(self, role):
        l = self.of(role); return l[0] if l else None
    def cached(self, key, fn):
        if key not in self._cache: self._cache[key] = fn()
        return self._cache[key]
    def fact(self, role, key):
        """First 'Key : value' of a Format-List style entry (os.txt, collector.txt ...)."""
        e = self.first(role)
        if e is None: return None
        for b in P.parse_blocks(e.text):
            if key in b: return b[key][0]
        return None
    def file_sha(self, path):
        e = self.entries.get(path); return (e.raw_sha, e.red_sha) if e else (None, None)
    def line_text(self, path, n):
        e = self.entries.get(path); return e.text[n - 1] if e is not None and 1 <= n <= len(e.text) else None

    def artifact(self):
        return {"id": self.artifact_id, "name": self.name, "sha256": self.raw_sha, "redacted_sha256": self.redacted_sha, "collected_at": self.collected_at,
                "source_kind": self.source_kind, "files": len(self.entries)}

# ---------------------------------------------------------------- loaders
def _finish(items, kind, raw_sha, name, artifact_id, collected_at):
    entries = [Entry(p, d) for p, d in items if role_of(p)[0] is not None]
    if not any(e.role in ("inf", "reg", "auditpol", "os", "users", "firewall", "gpresult") for e in entries):
        raise Insufficient("the input holds none of the files the Windows rules read (secedit.inf, reg exports, auditpol.csv, ...)")
    return Bundle(entries, kind, raw_sha, artifact_id, collected_at, name)

def from_dir(root, collected_at=None, artifact_id=None, name=None):
    root = os.path.abspath(root)
    if not os.path.isdir(root): raise Insufficient("not a directory")
    items = []
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns.sort()
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            if os.path.islink(fp): continue
            rel = os.path.relpath(fp, root).replace(os.sep, "/")
            if role_of(rel)[0] is None: continue
            if os.path.getsize(fp) > MAX_FILE: raise Insufficient("a file is over the size limit: " + rel)
            items.append((rel, _slurp(fp)))
    return _finish(items, "dir", None, name or os.path.basename(root), artifact_id, collected_at)

def from_zip(path_or_bytes, collected_at=None, artifact_id=None, name=None):
    data = path_or_bytes if isinstance(path_or_bytes, (bytes, bytearray)) else open(path_or_bytes, "rb").read()
    nm = name or ("backup.zip" if isinstance(path_or_bytes, (bytes, bytearray)) else os.path.basename(str(path_or_bytes)))
    try: zf = zipfile.ZipFile(io.BytesIO(bytes(data)))
    except (zipfile.BadZipFile, OSError, EOFError) as e: raise Insufficient(f"not a readable zip archive: {type(e).__name__}")
    infos = [i for i in zf.infolist() if not i.is_dir()]
    if len(infos) > MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_TOTAL: raise Insufficient("archive is over the size limit")
    names = [_clean(i.filename) for i in infos]; strip = _strip_root(names); items = []
    try:
        for i, n in zip(infos, names):
            if i.file_size > MAX_FILE: continue
            n = n[len(strip):] if strip and n.startswith(strip) else n
            if role_of(n)[0] is not None: items.append((n, zf.read(i)))
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, NotImplementedError) as e: raise Insufficient(f"corrupt zip archive: {type(e).__name__}")
    return _finish(items, "backup", sha(bytes(data)), nm, artifact_id, collected_at)

def from_tar(path_or_bytes, collected_at=None, artifact_id=None, name=None):
    data = path_or_bytes if isinstance(path_or_bytes, (bytes, bytearray)) else open(path_or_bytes, "rb").read()
    nm = name or ("backup.tar" if isinstance(path_or_bytes, (bytes, bytearray)) else os.path.basename(str(path_or_bytes)))
    try: tf = tarfile.open(fileobj=io.BytesIO(bytes(data)), mode="r:*")
    except (tarfile.TarError, EOFError, OSError) as e: raise Insufficient(f"not a readable tar archive: {type(e).__name__}")
    items, total, count = [], 0, 0
    try:
        mem = [m for m in tf if m.isfile()]
        for m in mem:
            count += 1; total += m.size
            if count > MAX_MEMBERS or total > MAX_TOTAL: raise Insufficient("archive is over the size limit")
        names = [_clean(m.name) for m in mem]; strip = _strip_root(names)
        for m, n in zip(mem, names):
            n = n[len(strip):] if strip and n.startswith(strip) else n
            if m.size <= MAX_FILE and role_of(n)[0] is not None: items.append((n, tf.extractfile(m).read()))
    except (tarfile.TarError, EOFError, OSError) as e: raise Insufficient(f"truncated or corrupt tar archive: {type(e).__name__}")
    return _finish(items, "backup", sha(bytes(data)), nm, artifact_id, collected_at)

def from_path(path, **kw):
    if os.path.isdir(path): return from_dir(path, **kw)
    with open(path, "rb") as f: head = f.read(4)
    if head[:2] == b"PK": return from_zip(path, **kw)
    return from_tar(path, **kw)

# ---------------------------------------------------------------- live pull (one read-only PowerShell run, local or over WinRM)
def collector_text():
    with open(SCRIPT, encoding="utf-8") as f: return f.read()

def live_script():
    """The read-only collection script, wrapped so it runs in the stream mode: it prints one base64 frame per collected file and writes nothing.
    Hand it to any runner that executes PowerShell (a local session, WinRM run_ps, ssh to PowerShell remoting)."""
    return "& ([scriptblock]::Create(@'\n" + collector_text() + "\n'@)) -Stream\n"

def parse_live_stream(out):
    """'@@MMIT F <name> <base64>' per file and '@@MMIT E <text>' for a collection error. Raises Insufficient when no file came back or a frame is damaged."""
    items, errs = [], []
    for line in (out.decode("utf-8", "replace") if isinstance(out, (bytes, bytearray)) else out or "").splitlines():
        line = line.strip()
        if not line.startswith("@@MMIT "): continue
        kind, _, rest = line[7:].partition(" ")
        if kind == "F":
            nm, _, b64 = rest.partition(" ")
            try: items.append((_clean(nm), base64.b64decode(b64.encode("ascii"), validate=True)))
            except Exception: raise Insufficient("a frame of the live stream is damaged: " + nm[:60])
        elif kind == "E": errs.append(rest[:300])
    if not items: raise Insufficient("the live pull returned no files" + (": " + errs[0] if errs else ""))
    return items, errs

def from_live(runner, collected_at=None, artifact_id=None, name="live pull"):
    """runner(script) -> (rc, stdout, stderr). One read-only script, nothing interpolated into it."""
    rc, out, err = runner(live_script())
    items, errs = parse_live_stream(out or "")
    b = _finish(items, "live", None, name, artifact_id, collected_at)
    b.collect_errors = errs
    return b

def psrp_runner(client):
    """Adapter for a pypsrp Client (or anything with execute_ps(script) -> (output, streams, had_errors)). PowerShell remoting (PSRP) has no command-line length limit, which a script of
    this size needs; pywinrm's run_ps packs the script into one command line. Same rules as winrm_runner: the caller owns the connection and its credentials."""
    def run(script):
        out, streams, had_errors = client.execute_ps(script)
        errs = "\n".join(str(getattr(e, "message", e)) for e in (getattr(streams, "error", None) or []))
        return (1 if had_errors else 0), (out if isinstance(out, str) else "\n".join(str(x) for x in (out or []))), errs
    return run

def winrm_runner(session):
    """Adapter for a pywinrm Session (or anything with run_ps(script) -> .status_code .std_out .std_err). The session, its transport and its credentials belong to the caller;
    this module never imports pywinrm and never stores a credential."""
    def run(script):
        r = session.run_ps(script)
        dec = lambda x: x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else (x or "")
        return r.status_code, dec(r.std_out), dec(r.std_err)
    return run
