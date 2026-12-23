#!/usr/bin/env python3
"""Matt's Master IT Tool server agent - zero dependencies (Python 3.6+ stdlib). Linux and Windows.
Usage:  python3 mmit_agent.py --server https://itops --enroll <enrollment token> --key-file /etc/mmit-agent/agent.key   (first run: enrolls, saves key)
        python3 mmit_agent.py --server https://itops --key-file /etc/mmit-agent/agent.key [--interval 60] [--once] [--insecure]
        python3 mmit_agent.py --server https://itops --token <legacy per-asset token>
Install as a service on Linux: see README (systemd unit)."""
VERSION = "2.5.0"
CAPS = ["agent_update", "telemetry", "service_restart", "script_runner"]   # 2.4.0: click-only self-update; 2.5.0: telemetry suite + approval-gated service restart; 0.65: opt-in script runner
import argparse, base64, glob, hashlib, json, os, platform, re, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, urllib.request, urllib.error

def _os_release(path="/etc/os-release"):
    """/etc/os-release as a dict. platform.freedesktop_os_release() is Python 3.10+; RHEL / Rocky / Alma 9 run the
    agent on the system Python 3.9 (and RHEL 8 on 3.6), so fall back to parsing the file ourselves."""
    try:
        return platform.freedesktop_os_release()
    except Exception:
        pass
    r = {}
    for f in (path, "/usr/lib/os-release"):
        try:
            with open(f) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                        v = v[1:-1]
                    r[k.strip()] = v
            if r:
                return r
        except OSError:
            continue
    raise OSError("no os-release file")

def _os_name():
    """Distro name for the asset's OS field (e.g. 'Fedora Linux 45 (Server Edition) · kernel 6.x'), not the libc build string."""
    try:
        if platform.system() == "Linux":
            r = _os_release()
            return f"{r.get('PRETTY_NAME') or r.get('NAME')} · kernel {platform.release()}"[:80]
    except Exception:
        pass
    return platform.platform()

def cpu_percent():
    if os.path.exists("/proc/stat"):
        def snap():
            v = list(map(int, open("/proc/stat").readline().split()[1:])); return sum(v), v[3] + (v[4] if len(v) > 4 else 0)
        t1, i1 = snap(); time.sleep(1); t2, i2 = snap()
        return round(100 * (1 - (i2 - i1) / max(1, t2 - t1)), 1)
    if platform.system() == "Windows":
        out = os.popen("wmic cpu get loadpercentage /value").read()
        for l in out.splitlines():
            if "=" in l and l.split("=")[1].strip(): return float(l.split("=")[1])
    return None

def mem_percent():
    if os.path.exists("/proc/meminfo"):
        m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
        return round(100 * (1 - m.get("MemAvailable", m["MemFree"]) / m["MemTotal"]), 1)
    if platform.system() == "Windows":
        import ctypes
        class MS(ctypes.Structure): _fields_ = [("l", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in "abcdefg"]
        s = MS(); s.l = ctypes.sizeof(MS); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)); return float(s.load)
    return None

def disk_percent():
    d = shutil.disk_usage("C:\\" if platform.system() == "Windows" else "/"); return round(100 * d.used / d.total, 1)

def uptime():
    if os.path.exists("/proc/uptime"):
        s = int(float(open("/proc/uptime").read().split()[0])); return f"{s//86400}d {s%86400//3600}h {s%3600//60}m"
    return None

# Certificate monitoring (2.1.0): public X.509 certificate files only. Never opens *.key files or names containing "key"
# (e.g. letsencrypt privkey.pem), sends only the first BEGIN CERTIFICATE block of each file, and never scans the network.
CERT_DEFAULT_GLOBS = ("/etc/letsencrypt/live/*/cert.pem", "/etc/nginx/ssl/*.crt", "/etc/nginx/certs/*.crt", "/etc/apache2/ssl/*.crt",
                      "/etc/httpd/ssl/*.crt", "/etc/mmit-agent/certs/*.crt", "/etc/mmit-agent/certs/*.pem")
CERT_EXT = (".crt", ".pem", ".cer")
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")

def cert_paths(path_file):
    pats = list(CERT_DEFAULT_GLOBS)
    try: pats += [l.strip() for l in open(path_file) if l.strip().startswith("/")]
    except OSError: pass
    out = []
    for pat in pats:
        for p in sorted(glob.glob(pat))[:50]:
            b = os.path.basename(p).lower()
            if not b.endswith(CERT_EXT) or "key" in b or not os.path.isfile(p): continue
            if p not in out: out.append(p)
    return out[:50]

def read_certs(path_file):
    out = []
    for p in cert_paths(path_file):
        try:
            if os.path.getsize(p) > 262144: continue
            with open(p, "r", errors="replace") as f: txt = f.read()
        except OSError: continue
        m = PEM_RE.search(txt)
        if m: out.append({"path": p, "pem": m.group(0)})
    return out

# ---------------------------------------------------------------- 2.2.0: OS details, software inventory, pending updates, job queue
# Inventory is sent on startup, every INV_EVERY check-ins (~hourly at --interval 60) and when MMIT asks (refresh job / no inventory yet),
# so the 60-second heartbeat stays tiny. Everything here is read-only except patch_apply, which only runs through the optional
# root helper (mmit-agent-patch.path/.service, installed with MMIT_ENABLE_PATCHING=1); the agent itself never gets root.
INV_EVERY = 60
PATCH_DIR_NAME = "patch"
PATCH_UNIT = "/etc/systemd/system/mmit-agent-patch.path"

def _env():
    home = os.environ.get("STATE_DIRECTORY") or os.environ.get("CACHE_DIRECTORY") or os.environ.get("HOME") or ""
    if not home or not os.access(home, os.W_OK):
        try:
            home = tempfile.gettempdir()
        except Exception:
            home = os.path.dirname(os.path.abspath(__file__))
    return dict(os.environ, HOME=home, XDG_CACHE_HOME=os.environ.get("CACHE_DIRECTORY") or home, LC_ALL="C", LANG="C")

def _run(cmd, timeout=300):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=_env(), universal_newlines=True)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError: return 127, "", "not found: " + cmd[0]
    except subprocess.TimeoutExpired: return 124, "", "timed out after %ss" % timeout

def os_details():
    d = {"family": "linux", "kernel": platform.release(), "arch": platform.machine()}
    try:
        r = _os_release(); d.update(name=r.get("PRETTY_NAME") or r.get("NAME"), version=r.get("VERSION_ID", ""), id=r.get("ID", ""))
    except Exception: d.update(name=platform.platform(), version="", id="")
    return d

def _has(c): return shutil.which(c) is not None

def packages():
    if _has("dpkg-query"):
        rc, out, _ = _run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${db:Status-Abbrev}\n"], 120)
        rows = [l.split("\t") for l in out.splitlines()]
        return [{"name": r[0], "version": r[1], "arch": r[2], "publisher": r[3][:120]} for r in rows if len(r) >= 5 and r[4].startswith("ii")]
    if _has("rpm"):
        rc, out, _ = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n"], 120)
        return [{"name": r[0], "version": r[1], "arch": r[2], "publisher": ("" if r[3] == "(none)" else r[3])[:120]} for r in (l.split("\t") for l in out.splitlines()) if len(r) >= 4]
    return []

APT_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) ([^\[)]*?)(?: \[[^\]]*\])?\)")
def parse_apt_sim(out):
    res = []
    for l in out.splitlines():
        m = APT_INST.match(l)
        if m: res.append({"name": m.group(1), "current": m.group(2) or "", "available": m.group(3), "security": "-security" in m.group(4), "source": m.group(4).strip()})
    return res

def _nevra_name(s):
    s = re.sub(r"\.(x86_64|aarch64|i686|noarch|ppc64le|s390x|src)$", "", s.strip()); p = s.rsplit("-", 2)
    return p[0] if len(p) == 3 else s

ARCHES = ("x86_64", "aarch64", "i686", "i386", "noarch", "ppc64le", "s390x", "src", "armv7hl")

def _split_arch(na):
    """'openssl-libs.x86_64' -> ('openssl-libs', 'x86_64'); names without a known arch suffix come back unchanged with arch ''."""
    if "." in na:
        n, a = na.rsplit(".", 1)
        if a in ARCHES: return n, a
    return na, ""

def parse_rpm_installed(out):
    """rpm -qa --qf '%{NAME}\t%{ARCH}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n' -> {(name, arch): evr, name: evr}.
    The EVR is written the way dnf check-update prints it ('1:3.0.7-27.el9' with an epoch, '6.17.9-300.fc45' without), so the
    current and available columns compare like for like. With several arches of one name (multilib) the bare-name key keeps the
    first one seen; lookups prefer the exact (name, arch) pair."""
    m = {}
    for l in out.splitlines():
        f = l.split("\t")
        if len(f) < 4 or not f[0]: continue
        ep = f[2].strip()
        evr = ("%s:%s" % (ep, f[3]) if ep and ep not in ("(none)", "0") else f[3]).strip()
        m[(f[0], f[1])] = evr
        m.setdefault(f[0], evr)
    return m

def rpm_installed_map():
    if not _has("rpm"): return {}
    rc, out, _ = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{ARCH}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n"], 120)
    return parse_rpm_installed(out) if rc == 0 else {}

def parse_dnf_check(out, sec_names=(), installed=None):
    """dnf check-update rows ('openssl.x86_64  1:3.0.7-28.el9  baseos'). 'current' is the installed EVR from the rpm map
    (exact name + arch first, then the bare name); a package that is not installed yet (new dependency / obsoleting) stays ''."""
    installed = installed or {}
    res = []
    for l in out.splitlines():
        f = l.split()
        if len(f) != 3 or "." not in f[0] or f[0].startswith(("Last", "Obsoleting")) or not re.match(r"^[\w:.+~^-]+$", f[1]): continue
        n, arch = _split_arch(f[0])
        if not arch: n = f[0].rsplit(".", 1)[0]
        cur = installed.get((n, arch)) or installed.get(n) or ""
        res.append({"name": n, "current": cur, "available": f[1], "security": n in sec_names, "source": f[2]})
    return res

def dnf_security_names():
    rc, out, _ = _run(["dnf", "-q", "advisory", "list", "--updates", "--security"], 300)
    if rc != 0 or not out.strip(): rc, out, _ = _run(["dnf", "-q", "updateinfo", "list", "--updates", "security"], 300)
    names = set()
    for l in out.splitlines():
        f = l.split()
        if len(f) >= 3 and re.match(r"[A-Z][A-Za-z0-9]*-\d{4}", f[0]):
            nv = next((x for x in reversed(f[1:]) if re.search(r"-\d[^-]*-[^-]+$", x)), None)
            if nv: names.add(_nevra_name(nv))
    return names

def pending_updates():
    """-> (list, raw simulate output). Read-only: apt-get -s / dnf check-update never change the host."""
    if _has("apt-get"):
        rc, out, err = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 300)
        return parse_apt_sim(out), (out + err)
    if _has("dnf"):
        rc, out, err = _run(["dnf", "-q", "check-update"], 300)
        sec = dnf_security_names()
        return parse_dnf_check(out, sec, rpm_installed_map()), (out + err) or "No updates available (dnf check-update returned nothing)."
    return [], "no supported package manager (apt-get / dnf)"

def reboot_required():
    if os.path.exists("/var/run/reboot-required"): return True
    if _has("needs-restarting"): return _run(["needs-restarting", "-r"], 120)[0] == 1
    if _has("dnf"): return _run(["dnf", "-q", "needs-restarting", "-r"], 120)[0] == 1
    return False

def inventory():
    pend, _raw = pending_updates()
    return {"os": os_details(), "packages": packages()[:20000], "pending": pend[:5000], "reboot_required": reboot_required(),
            "patch_apply_enabled": os.path.exists(PATCH_UNIT), "collected": time.strftime("%Y-%m-%d %H:%M:%S")}

def run_job(job, key_dir):
    """-> result dict for /api/agent/job-result, or None when the job continues in the root patch helper."""
    kind = job.get("type")
    if kind == "refresh_inventory":
        inv = inventory(); return {"status": "Done", "inventory": inv, "output": "Inventory refreshed: %d packages, %d pending updates (%d security), reboot required: %s" % (
            len(inv["packages"]), len(inv["pending"]), sum(1 for p in inv["pending"] if p["security"]), inv["reboot_required"])}
    if kind == "patch_dry_run":
        pend, raw = pending_updates()
        lines = ["DRY RUN (simulation only, nothing installed): %d package(s) would be upgraded, %d security." % (len(pend), sum(1 for p in pend if p["security"]))]
        lines += ["  %s %s -> %s%s" % (p["name"], p["current"] or "", p["available"], "  [security]" if p["security"] else "") for p in pend]
        lines += ["", "--- package manager simulate output ---", raw[-60000:]]
        return {"status": "Done", "exit_code": 0, "output": "\n".join(lines), "pending": pend}
    if kind == "patch_apply":
        if not os.path.exists(PATCH_UNIT):
            return {"status": "Refused", "output": "Patching is not enabled on this host. Re-run the agent installer with MMIT_ENABLE_PATCHING=1 to install the root patch helper (mmit-agent-patch.path)."}
        d = os.path.join(key_dir, PATCH_DIR_NAME); os.makedirs(d, mode=0o700, exist_ok=True)
        req = {"job_id": int(job.get("id") or 0), "reboot_policy": str(job.get("reboot_policy") or "never")}
        tmp = os.path.join(d, "request.tmp")
        with open(tmp, "w") as f: json.dump(req, f)
        os.replace(tmp, os.path.join(d, "request.json"))
        return None
    return {"status": "Failed", "output": "unknown job type %r" % kind}

def patch_results(key_dir):
    """Results the root helper left behind: [(job_id, result dict)], files removed after reading."""
    out = []
    for p in glob.glob(os.path.join(key_dir, PATCH_DIR_NAME, "result-*.json")):
        try:
            with open(p) as f: r = json.load(f)
            os.remove(p); out.append((int(r.get("job_id") or 0), r))
        except (OSError, ValueError): pass
    return out

def patch_helper(key_dir):
    """Runs as root from mmit-agent-patch.service only. Fixed commands (nothing from the request reaches a command line);
    stdout/stderr captured and handed back to the agent as result-<job>.json."""
    d = os.path.join(key_dir, PATCH_DIR_NAME); rq = os.path.join(d, "request.json")
    try:
        fd = os.open(rq, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)); raw = os.read(fd, 4096); os.close(fd); os.remove(rq)
        req = json.loads(raw.decode() or "{}"); jid = int(req.get("job_id") or 0); pol = str(req.get("reboot_policy") or "never")
    except (OSError, ValueError): return
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", LC_ALL="C")
    if shutil.which("apt-get"): cmds = [["apt-get", "update"], ["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade"]]
    elif shutil.which("dnf"): cmds = [["dnf", "-y", "upgrade"]]
    else: cmds = []
    log, rc = [], 0 if cmds else 1
    for c in cmds:
        p = subprocess.run(c, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, universal_newlines=True, timeout=7200)
        log.append("$ " + " ".join(c) + "\n" + p.stdout[-200000:]); rc = p.returncode
        if rc != 0: break
    rb = reboot_required()
    if rc == 0 and rb and pol == "reboot_if_required":
        subprocess.run(["shutdown", "-r", "+5", "MMIT patch run: reboot required"]); log.append("Reboot scheduled in 5 minutes (policy: reboot if required).")
    elif rb: log.append("Reboot required; not rebooting (policy: %s)." % pol)
    res = {"job_id": jid, "status": "Done" if rc == 0 else "Failed", "exit_code": rc, "output": "\n".join(log) or "no supported package manager", "reboot_required": rb}
    tgt = os.path.join(d, "result-%d.json" % jid)
    try: os.remove(tgt)
    except OSError: pass
    fd = os.open(tgt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.write(fd, json.dumps(res).encode()); os.close(fd)
    try: st = os.stat(d); os.chown(tgt, st.st_uid, st.st_gid)
    except OSError: pass

# ---------------------------------------------------------------- 2.4.0: click-only self-update
# Only ever runs because an admin clicked "Update agent" in MMIT (agent_update job). Downloads the script from MMIT with this agent's key,
# refuses on any SHA-256, version or syntax mismatch (the running script is never touched in that case), keeps <script>.bak-<old version>,
# swaps the new file in with os.replace (atomic on the same filesystem) and then exits so systemd / launchd starts the new version.
UPDATE_PATH_PREFIX = "/api/agent/script/"
MAX_SCRIPT = 2 * 1024 * 1024

def _http_open(req, timeout=15, context=None):
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Refused unsupported URL scheme: %r" % (scheme,))
    handlers = [urllib.request.HTTPSHandler(context=context)] if context is not None else []
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)

def fetch_script(server, path, key, ctx):
    req = urllib.request.Request(server.rstrip("/") + path, headers={"X-Agent-Token": key, "User-Agent": "mmit-agent/" + VERSION})
    r = _http_open(req, timeout=60, context=ctx)
    data = r.read(MAX_SCRIPT + 1)
    if len(data) > MAX_SCRIPT: raise ValueError("agent script larger than %d bytes" % MAX_SCRIPT)
    return data, (r.headers.get("X-MMIT-SHA256") or "").lower()

def self_update(job, script_path, fetch):
    """fetch(path) -> (bytes, header sha256). Returns a job-result dict; result['restart'] is True only after a successful replace."""
    want = str(job.get("sha256") or "").lower(); tv = str(job.get("target_version") or ""); path = str(job.get("path") or UPDATE_PATH_PREFIX + "py")
    if not re.match(r"^[0-9a-f]{64}$", want): return {"status": "Refused", "output": "agent_update job has no valid sha256; nothing changed"}
    if not path.startswith(UPDATE_PATH_PREFIX) or ".." in path: return {"status": "Refused", "output": "agent_update path must be under %s; nothing changed" % UPDATE_PATH_PREFIX}
    try: data, hdr = fetch(path)
    except Exception as e: return {"status": "Failed", "output": "download failed (%s: %s); agent %s unchanged" % (type(e).__name__, e, VERSION)}
    got = hashlib.sha256(data).hexdigest()
    if got != want or (hdr and hdr != want):
        return {"status": "Failed", "exit_code": 2, "output": "SHA-256 mismatch: expected %s, got %s%s; update refused, agent %s unchanged" % (want, got, (" (server header %s)" % hdr) if hdr and hdr != want else "", VERSION)}
    m = re.search(rb'^VERSION = "([^"]+)"', data, re.M); newv = m.group(1).decode() if m else ""
    if tv and newv != tv: return {"status": "Failed", "exit_code": 3, "output": "downloaded script is version %r, job expected %r; update refused, agent %s unchanged" % (newv, tv, VERSION)}
    try: compile(data, script_path, "exec")
    except SyntaxError as e: return {"status": "Failed", "exit_code": 4, "output": "downloaded script failed the Python syntax check (%s); update refused, agent %s unchanged" % (e, VERSION)}
    d = os.path.dirname(os.path.abspath(script_path)); base = os.path.basename(script_path)
    tmp = os.path.join(d, "." + base + ".new"); bak = os.path.join(d, base + ".bak-" + re.sub(r"[^0-9A-Za-z.\-]", "_", VERSION))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o700)
        try: os.write(fd, data); os.fsync(fd)
        finally: os.close(fd)
        os.chmod(tmp, 0o700)
        shutil.copy2(script_path, bak)
        os.replace(tmp, script_path)
    except OSError as e:
        try: os.remove(tmp)
        except OSError: pass
        return {"status": "Failed", "exit_code": 5, "output": "could not replace %s (%s); agent %s unchanged. Re-run the installer once so the agent user owns its folder." % (script_path, e, VERSION)}
    return {"status": "Done", "exit_code": 0, "restart": True, "output": "Agent updated %s -> %s (SHA-256 %s verified, syntax OK). Backup: %s. Restarting into the new version." % (VERSION, newv or tv, got, bak)}

class AgentHTTPError(Exception):
    def __init__(self, code, detail, server_hdr): super().__init__(f"HTTP {code}"); self.code, self.detail, self.server_hdr = code, detail, server_hdr

def post(server, path, body, ctx, key=None):
    h = {"Content-Type": "application/json"}
    if key: h["X-Agent-Token"] = key
    try: r = _http_open(urllib.request.Request(server.rstrip("/") + path, data=json.dumps(body).encode(), headers=h, method="POST"), timeout=15, context=ctx)
    except urllib.error.HTTPError as e:
        raw = (e.read() or b"")[:400].decode("utf-8", "replace")
        try: detail = json.loads(raw).get("detail") or raw
        except ValueError: detail = raw
        raise AgentHTTPError(e.code, str(detail).strip()[:200], e.headers.get("Server", "") if e.headers else "")
    return json.loads(r.read().decode() or "{}")

def explain(server, e):
    """Actionable one-line reason for an enrollment failure (never echoes the token)."""
    if isinstance(e, AgentHTTPError):
        if e.code == 401: return f"MMIT rejected the enrollment: {e.detail}. Create a new token in MMIT > Monitoring > Agents > Add agent (tokens are single-use and expire)."
        if e.code == 403 and ("cloudflare" in e.server_hdr.lower() or "error code: 10" in e.detail):
            return (f"Blocked by a proxy/CDN in front of {server} ({e.server_hdr or 'proxy'}: {e.detail}) before reaching MMIT. "
                    "Use the server's internal URL as MMIT_SERVER, or have the proxy administrator explicitly allow agent access to /api/agent/*.")
        if e.code == 403 and "platform mismatch" in e.detail: return f"MMIT refused the enrollment: {e.detail}"
        if e.code == 429: return f"MMIT is rate-limiting this host after repeated failed enrollments ({e.detail}). Wait, then retry with a valid token."
        return f"Server returned HTTP {e.code} ({e.server_hdr or 'unknown server'}): {e.detail}"
    if isinstance(e, urllib.error.URLError) and "CERTIFICATE_VERIFY_FAILED" in str(e.reason):
        return (f"TLS certificate of {server} not trusted: {e.reason}. Self-signed or private CA? Use 'Trust MMIT's certificate' in Add Agent "
                "(MMIT_CA_SHA256); if a pinned certificate fails, MMIT's certificate changed or the connection is being intercepted.")
    if isinstance(e, urllib.error.URLError): return f"Cannot reach {server}: {e.reason}. Check MMIT_SERVER, DNS and TLS (MMIT_INSECURE=1 only for self-signed lab certificates)."
    return f"{type(e).__name__}: {e}"

def ident():
    ip = None
    try: s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); ip = s.getsockname()[0]; s.close()
    except Exception: pass
    plat = "macos" if platform.system() == "Darwin" else "windows" if platform.system() == "Windows" else "rhel" if os.path.exists("/etc/redhat-release") else "ubuntu"
    serial = None
    for f in ("/sys/class/dmi/id/product_serial",):
        try: serial = open(f).read().strip() or None
        except Exception: pass
    return {"hostname": socket.gethostname(), "ip": ip, "os": _os_name(), "platform": plat, "version": VERSION, "serial": serial, "caps": CAPS}

def pinned_context(ca_file):
    """TLS context that trusts only the pinned MMIT certificate (self-signed leaf or private CA). Chain and expiry are verified;
    the host name is not, because agents often reach MMIT by IP and the pin already authenticates the server."""
    ctx = ssl.create_default_context(cafile=ca_file); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx

def _insecure_context():
    """Explicit operator opt-in (--insecure) TLS context for self-signed lab servers without a pinned CA."""
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    return ctx

# 2.5.0: strict service-name allowlist. Matches the task rule ^[A-Za-z0-9_.@-]{1,128}$ and additionally refuses a
# leading "-" (looks like a systemctl flag) or any "..", so nothing but a plain unit name ever reaches systemctl.
_SR_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
_SR_DENY = frozenset({"sshd", "ssh", "sshd.service", "ssh.service", "systemd-journald", "systemd-journald.service", "dbus", "dbus.service", "init", "systemd", "mmit-agent", "mmit-agent.service"})
SERVICE_RESTART_TIMEOUT = 30
_TELEMETRY_UNSUPPORTED = set()   # servers that answered 404/405/501 to an optional 2.5.0 endpoint: stop asking this process


def valid_service_name(svc):
    """True only for a plain service name that is safe to pass as one argv element (never through a shell)."""
    if not isinstance(svc, str):
        return False
    svc = svc.strip()
    if not _SR_NAME_RE.match(svc) or svc.startswith("-") or ".." in svc:
        return False
    return True


def _read_text(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(limit)
    except Exception:
        return ""


def _sysctl_units(state):
    """Service unit names in a given state (bounded). Empty list when systemctl is missing or fails."""
    if not shutil.which("systemctl"):
        return []
    try:
        p = subprocess.run(["systemctl", "list-units", "--type=service", "--state=" + state, "--no-legend", "--plain", "--no-pager"],
                           capture_output=True, text=True, timeout=15, check=False)
    except Exception:
        return []
    out = []
    for line in (p.stdout or "").splitlines()[:500]:
        parts = line.split()
        if parts and parts[0].endswith(".service"):
            out.append(parts[0][:128])
    return out


def _hex_addr(h, v6=False):
    try:
        import ipaddress
        b = bytes.fromhex(h)
        if not v6:
            b = b[::-1]
        else:
            b = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
        return str(ipaddress.ip_address(b))
    except Exception:
        return h


def _inode_pids():
    """socket inode -> (pid, process name), bounded scan of /proc."""
    m = {}
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()][:4096]
    except Exception:
        return m
    for pid in pids:
        fdd = "/proc/%s/fd" % pid
        try:
            fds = os.listdir(fdd)
        except Exception:
            continue
        name = None
        for fd in fds[:512]:
            try:
                tgt = os.readlink(os.path.join(fdd, fd))
            except Exception:
                continue
            if tgt.startswith("socket:[") and tgt.endswith("]"):
                if name is None:
                    name = _read_text("/proc/%s/comm" % pid, 256).strip()[:128]
                m.setdefault(tgt[8:-1], (int(pid), name))
    return m


def _pid_unit(pid):
    if not pid:
        return ""
    for line in _read_text("/proc/%d/cgroup" % pid, 8192).splitlines():
        mm = re.search(r"/([A-Za-z0-9@._\\-]+\.service)", line)
        if mm:
            return mm.group(1)[:128]
    return ""


def _collect_listeners():
    out = []
    inodes = None
    for path, proto, v6, want in (("/proc/net/tcp", "tcp", False, "0A"), ("/proc/net/tcp6", "tcp6", True, "0A"),
                                  ("/proc/net/udp", "udp", False, "07"), ("/proc/net/udp6", "udp6", True, "07")):
        txt = _read_text(path)
        for line in txt.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10 or parts[3] != want or ":" not in parts[1]:
                continue
            h, _, port_h = parts[1].rpartition(":")
            try:
                port = int(port_h, 16)
            except ValueError:
                continue
            if not 1 <= port <= 65535:
                continue
            if inodes is None:
                inodes = _inode_pids()
            pid, pname = inodes.get(parts[9], (0, ""))
            out.append({"proto": proto, "bind_addr": _hex_addr(h, v6)[:128], "port": port, "pid": pid, "process_name": pname,
                        "unit_name": _pid_unit(pid), "state": "LISTEN" if want == "0A" else "UNCONN"})
            if len(out) >= 500:
                return out
    return out


def _prefix_len(mask_hex):
    try:
        b = bytes.fromhex(mask_hex)[::-1]
        return bin(int.from_bytes(b, "big")).count("1")
    except Exception:
        return None


def _collect_nics():
    out = []
    base = "/sys/class/net"
    try:
        names = sorted(os.listdir(base))[:128]
    except Exception:
        return out
    v6 = {}
    for line in _read_text("/proc/net/if_inet6").splitlines():
        p = line.split()
        if len(p) >= 6:
            try:
                import ipaddress
                addr = str(ipaddress.IPv6Address(bytes.fromhex(p[0])))
                v6.setdefault(p[5], []).append("%s/%d" % (addr, int(p[2], 16)))
            except Exception:
                pass
    v4map = {}
    if shutil.which("ip"):
        try:
            pr = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=8, check=False)
            for line in (pr.stdout or "").splitlines():
                p = line.split()
                if len(p) >= 4 and p[2] == "inet":
                    v4map.setdefault(p[1].split("@")[0], []).append(p[3])
        except Exception:
            pass
    for n in names:
        d = os.path.join(base, n)
        mtu = _read_text(os.path.join(d, "mtu"), 32).strip()
        speed = _read_text(os.path.join(d, "speed"), 32).strip()
        out.append({"iface": n[:64], "mac": _read_text(os.path.join(d, "address"), 64).strip()[:32],
                    "state": _read_text(os.path.join(d, "operstate"), 32).strip()[:32],
                    "cidrs": (v4map.get(n, []) + v6.get(n, []))[:32],
                    "mtu": int(mtu) if mtu.isdigit() else 0,
                    "speed": (speed + "Mb/s") if speed.isdigit() and int(speed) > 0 else ""})
    return out


def _collect_routes():
    out = []
    for line in _read_text("/proc/net/route").splitlines()[1:257]:
        p = line.split()
        if len(p) < 8:
            continue
        try:
            dst = _hex_addr(p[1]); gw = _hex_addr(p[2]); plen = _prefix_len(p[7])
            out.append({"destination": "%s/%s" % (dst, plen if plen is not None else 32), "gateway": "" if not gw.strip("0.") else gw,
                        "iface": p[0][:64], "metric": int(p[6]) if p[6].isdigit() else 0, "proto": "", "scope": ""})
        except Exception:
            continue
    for line in _read_text("/proc/net/ipv6_route").splitlines()[:256]:
        p = line.split()
        if len(p) < 10:
            continue
        try:
            import ipaddress
            dst = str(ipaddress.IPv6Address(bytes.fromhex(p[0]))); gw = str(ipaddress.IPv6Address(bytes.fromhex(p[4])))
            out.append({"destination": "%s/%d" % (dst, int(p[1], 16)), "gateway": "" if gw == "::" else gw,
                        "iface": p[9][:64], "metric": int(p[5], 16), "proto": "", "scope": ""})
        except Exception:
            continue
    return out[:512]


def _net_dev():
    out = []
    for line in _read_text("/proc/net/dev").splitlines()[2:130]:
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        v = rest.split()
        if len(v) >= 16:
            try:
                out.append({"iface": name.strip()[:64], "rx_bytes": int(v[0]), "rx_packets": int(v[1]), "rx_errs": int(v[2]),
                            "tx_bytes": int(v[8]), "tx_packets": int(v[9]), "tx_errs": int(v[10])})
            except ValueError:
                continue
    return out


def _host_metrics():
    h = {}
    try: h["cpu_percent"] = cpu_percent()
    except Exception: h["cpu_percent"] = None
    try: h["mem_percent"] = mem_percent()
    except Exception: h["mem_percent"] = None
    try: h["disk_percent"] = disk_percent()
    except Exception: h["disk_percent"] = None
    la = _read_text("/proc/loadavg", 128).split()
    try: h["loadavg"] = [float(x) for x in la[:3]]
    except ValueError: h["loadavg"] = []
    up = _read_text("/proc/uptime", 64).split()
    try: h["uptime_seconds"] = int(float(up[0]))
    except (IndexError, ValueError): h["uptime_seconds"] = None
    try:
        st = os.statvfs("/")
        h["disk_root"] = {"total_bytes": st.f_blocks * st.f_frsize, "free_bytes": st.f_bavail * st.f_frsize}
    except Exception:
        h["disk_root"] = {}
    mi = {}
    for line in _read_text("/proc/meminfo", 65536).splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            try: mi[k] = int(v.split()[0]) * 1024
            except (IndexError, ValueError): pass
    h["meminfo"] = mi
    h["net_dev"] = _net_dev()
    h["services_active"] = _sysctl_units("running")
    h["services_failed"] = _sysctl_units("failed")
    return h



_PRIV_GROUPS = frozenset({"sudo", "wheel", "adm", "docker", "lxd", "libvirt", "root"})
_CERT_GLOBS = (
    "/etc/nginx/ssl/*.pem", "/etc/nginx/ssl/*.crt", "/etc/nginx/certs/*.pem", "/etc/nginx/certs/*.crt",
    "/etc/apache2/ssl/*.pem", "/etc/apache2/ssl/*.crt", "/etc/httpd/conf/ssl.crt/*.crt",
    "/etc/letsencrypt/live/*/fullchain.pem", "/etc/letsencrypt/live/*/cert.pem",
    "/etc/pki/tls/certs/*.pem", "/etc/pki/tls/certs/*.crt",
    "/etc/ssl/localcerts/*.pem", "/etc/ssl/localcerts/*.crt",
    "/etc/mmit-agent/*.pem",
)
_SBOM_CACHE = {"ts": 0.0, "data": None}


def _collect_hygiene():
    """Bounded read-only host hygiene: privileged group members + readable SSH authorized_keys fingerprints (never private keys)."""
    out = []
    for line in _read_text("/etc/group", 262144).splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        grp = parts[0].strip()
        if grp not in _PRIV_GROUPS:
            continue
        members = [m.strip() for m in parts[3].split(",") if m.strip()]
        sev = "Medium" if grp in ("docker", "lxd") else "Info"
        for m in members[:64]:
            out.append({"kind": "admin_member", "principal": m[:128], "detail": "group=" + grp, "severity": sev, "fingerprint": ""})
            if len(out) >= 128:
                break
        if len(out) >= 128:
            break

    key_paths = ["/root/.ssh/authorized_keys"]
    try:
        key_paths.extend(sorted(glob.glob("/home/*/.ssh/authorized_keys"))[:64])
    except Exception:
        pass
    for kp in key_paths:
        if len(out) >= 256:
            break
        txt = _read_text(kp, 65536)
        if not txt:
            continue
        user = "root" if kp.startswith("/root/") else kp.split("/")[2]
        for raw in txt.splitlines()[:64]:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            toks = s.split()
            kt = ""
            b64 = ""
            comment = ""
            for idx, tok in enumerate(toks):
                if tok.startswith(("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")):
                    kt = tok
                    b64 = toks[idx + 1] if idx + 1 < len(toks) else ""
                    comment = " ".join(toks[idx + 2:])[:80] if idx + 2 < len(toks) else ""
                    break
            if not kt or not b64:
                continue
            try:
                blob = base64.b64decode(b64.encode("ascii"), validate=True)
                fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
            except Exception:
                fp = ""
            sev = "High" if kt in ("ssh-dss", "ssh-rsa") else "Info"
            out.append({"kind": "ssh_authorized_keys", "principal": user[:128], "detail": (kt + (" " + comment if comment else ""))[:200], "severity": sev, "fingerprint": fp[:128]})
            if len(out) >= 256:
                break
    return out


def _collect_local_certs():
    """Bounded read-only local TLS certificate metadata via openssl x509 (public certs only, never .key files)."""
    if not shutil.which("openssl"):
        return []
    seen = set()
    out = []
    for pat in _CERT_GLOBS:
        try:
            paths = sorted(glob.glob(pat))[:32]
        except Exception:
            continue
        for cp in paths:
            if len(out) >= 32:
                return out
            low = cp.lower()
            if low.endswith(".key") or "ca-bundle" in low or "trust" in low or cp in seen:
                continue
            seen.add(cp)
            try:
                if not os.path.isfile(cp) or os.path.getsize(cp) > 262144:
                    continue
                head = _read_text(cp, 256)
                if "BEGIN CERTIFICATE" not in head or "PRIVATE KEY" in head:
                    continue
                p1 = subprocess.run(
                    ["openssl", "x509", "-in", cp, "-noout", "-subject", "-issuer", "-enddate", "-fingerprint", "-sha256", "-ext", "subjectAltName"],
                    capture_output=True, text=True, timeout=5, check=False,
                )
            except Exception:
                continue
            if p1.returncode != 0 or not p1.stdout:
                continue
            subj = iss = na = fp = ""
            sans = []
            for line in p1.stdout.splitlines():
                ls = line.strip()
                if ls.startswith("subject="):
                    subj = ls[8:].strip()[:240]
                elif ls.startswith("issuer="):
                    iss = ls[7:].strip()[:240]
                elif ls.startswith("notAfter="):
                    na = ls[9:].strip()[:64]
                elif "Fingerprint=" in ls:
                    fp = ls.split("Fingerprint=", 1)[1].strip().replace(":", "").lower()[:96]
                elif "DNS:" in ls or "IP Address:" in ls:
                    for part in ls.split(","):
                        ps = part.strip()
                        if ps.startswith(("DNS:", "IP Address:")):
                            sans.append(ps[:128])
            if subj or na:
                out.append({"path": cp[:260], "subject": subj, "issuer": iss, "not_after": na, "sans": sans[:32], "sha256": fp})
    return out


def _collect_sbom():
    """Cached package SBOM summary (refreshed hourly so 60s heartbeats stay fast)."""
    now_t = time.time()
    if _SBOM_CACHE["data"] is not None and (now_t - _SBOM_CACHE["ts"]) < 3600:
        return _SBOM_CACHE["data"]
    pm = "dpkg" if _has("dpkg-query") else "rpm" if _has("rpm") else ""
    if not pm:
        return {}
    pkgs = packages()
    if not pkgs:
        return {}
    data = {
        "pkg_manager": pm,
        "pkg_count": len(pkgs),
        "top_packages": [{"name": x["name"][:128], "version": x["version"][:64]} for x in pkgs[:100]],
    }
    _SBOM_CACHE["ts"] = now_t
    _SBOM_CACHE["data"] = data
    return data


def collect_telemetry():
    """Pure-stdlib host telemetry in the schema POST /api/agent/telemetry stores (listeners, nics, routes, hygiene,
    local_certs, sbom, plus a bounded read-only 'host' metrics block). Never raises: an unreadable source yields empty."""
    tel = {}
    for key, fn in (
        ("listeners", _collect_listeners),
        ("nics", _collect_nics),
        ("routes", _collect_routes),
        ("hygiene", _collect_hygiene),
        ("local_certs", _collect_local_certs),
        ("sbom", _collect_sbom),
        ("host", _host_metrics),
    ):
        try:
            tel[key] = fn()
        except Exception:
            tel[key] = {} if key in ("host", "sbom") else []
    if not tel.get("nics"):
        # Guarantee at least one stored section so the host shows as reporting even on odd / minimal systems.
        tel["nics"] = [{"iface": "unknown", "mac": "", "state": "", "cidrs": [], "mtu": 0, "speed": ""}]
    plat = "macos" if platform.system() == "Darwin" else "windows" if platform.system() == "Windows" else "linux"
    return {"version": VERSION, "platform": plat, "telemetry": tel}


def _optional_call(server, path, ctx, key, body=None, method="POST"):
    """Call an optional 2.5.0 endpoint. Returns parsed JSON, or None on any error (404/older server, network, bad JSON)."""
    if path in _TELEMETRY_UNSUPPORTED:
        return None
    h = {"X-Agent-Token": key, "User-Agent": "mmit-agent/" + VERSION}
    data = None
    if body is not None:
        h["Content-Type"] = "application/json"; data = json.dumps(body).encode()
    try:
        r = _http_open(urllib.request.Request(server.rstrip("/") + path, data=data, headers=h, method=method), timeout=20, context=ctx)
        return json.loads(r.read(4 * 1024 * 1024).decode() or "{}")
    except urllib.error.HTTPError as e:
        if e.code in (404, 405, 501):
            _TELEMETRY_UNSUPPORTED.add(path)
        return None
    except Exception:
        return None


def send_telemetry(server, key, ctx, payload=None):
    """POST collected telemetry to /api/agent/telemetry. Non-fatal: returns the server reply dict or None."""
    try:
        if payload is None:
            payload = collect_telemetry()
        r = _optional_call(server, "/api/agent/telemetry", ctx, key, payload, "POST")
        return r if isinstance(r, dict) else None
    except Exception:
        return None


def _svc_state(svc):
    try:
        p = subprocess.run(["systemctl", "is-active", "--", svc], capture_output=True, text=True, timeout=10, check=False)
        return ((p.stdout or p.stderr or "").strip() or "unknown")[:64]
    except Exception:
        return "unknown"


def poll_service_restarts(server, key, ctx):
    """Fetch approved restart jobs, validate each service name, restart with systemctl (argv, no shell), report back.
    Non-fatal on every error, including older servers without the endpoint. Returns number of jobs handled."""
    handled = 0
    try:
        data = _optional_call(server, "/api/agent/service-restart/pending", ctx, key, None, "GET")
        if not isinstance(data, dict):
            return 0
        jobs = data.get("jobs") or []
        if not isinstance(jobs, list):
            return 0
        for j in jobs[:10]:
            if not isinstance(j, dict):
                continue
            svc = j.get("service_name")
            svc = svc.strip() if isinstance(svc, str) else ""
            jid = j.get("job_id")
            try:
                jid = int(jid)
            except (TypeError, ValueError):
                continue
            pre = post_st = "unknown"; rc = 1; out = ""
            if not valid_service_name(svc) or svc.lower() in _SR_DENY or (svc.lower()[:-8] if svc.lower().endswith(".service") else svc.lower()) in _SR_DENY:
                rc = 126
                out = "Refused invalid or denylisted service name"
            elif platform.system() == "Windows" or not shutil.which("systemctl"):
                rc = 125
                out = "systemctl not available on this host; restart not attempted"
            else:
                pre = _svc_state(svc)
                try:
                    p1 = subprocess.run(["systemctl", "restart", svc], capture_output=True, text=True, timeout=SERVICE_RESTART_TIMEOUT, check=False)
                    rc = int(p1.returncode)
                    out = ((p1.stdout or "") + (p1.stderr or "")).strip()
                except subprocess.TimeoutExpired:
                    rc = 124; out = "systemctl restart timed out after %ds" % SERVICE_RESTART_TIMEOUT
                except Exception as e:
                    rc = 1; out = "systemctl restart failed: %s" % type(e).__name__
                post_st = _svc_state(svc)
            _optional_call(server, "/api/agent/service-restart/report", ctx, key,
                           {"job_id": jid, "pre_state": pre, "post_state": post_st, "exit_code": rc, "output": out[:1500]}, "POST")
            handled += 1
    except Exception:
        pass
    return handled




def _scripts_enabled(key_dir="/etc/mmit-agent"):
    """Local host opt-in guard: requires MMIT_ALLOW_SCRIPTS=1 or a local allow-scripts sentinel."""
    if os.environ.get("MMIT_ALLOW_SCRIPTS", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    for candidate in (os.path.join(key_dir or "/etc/mmit-agent", "allow-scripts"), "/etc/mmit-agent/allow-scripts"):
        try:
            if os.path.exists(candidate):
                return True
        except OSError:
            pass
    return False


def _script_tmp_dir(key_dir="/etc/mmit-agent"):
    for d in (
        os.environ.get("STATE_DIRECTORY"),
        os.environ.get("CACHE_DIRECTORY"),
        os.environ.get("HOME"),
        "/var/lib/mmit-agent",
        key_dir,
    ):
        if d and os.path.isdir(d) and os.access(d, os.W_OK):
            return d
    return tempfile.gettempdir()


def poll_agent_scripts(server, key, ctx, key_dir="/etc/mmit-agent"):
    """Fetch approved, HMAC-signed script jobs, verify local opt-in + SHA-256 content pin, run with
    /bin/bash (argv, no subshell) and bounded timeout/output, then report results."""
    handled = 0
    try:
        data = _optional_call(server, "/api/agent/scripts/pending", ctx, key, None, "GET")
        if not isinstance(data, dict):
            return 0
        jobs = data.get("jobs") or []
        if not isinstance(jobs, list):
            return 0
        for j in jobs[:5]:
            if not isinstance(j, dict):
                continue
            try:
                jid = int(j.get("job_id"))
            except (TypeError, ValueError):
                continue
            plat = str(j.get("platform") or "linux").strip().lower()
            body = str(j.get("body") or "")
            expected_sha = str(j.get("sha256") or "").strip().lower()
            try:
                timeout_sec = max(5, min(int(j.get("timeout_sec") or 60), 300))
            except (TypeError, ValueError):
                timeout_sec = 60
            t0 = time.time()
            rc = 1; stdout_s = ""; stderr_s = ""
            actual_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if not _scripts_enabled(key_dir):
                rc = 126
                stderr_s = "Script execution not enabled on this host (set MMIT_ALLOW_SCRIPTS=1 or create allow-scripts sentinel)"
            elif plat != "linux":
                rc = 125
                stderr_s = "Platform mismatch: Linux agent refused '%s' script" % plat
            elif not expected_sha or actual_sha != expected_sha:
                rc = 126
                stderr_s = "SHA-256 verification failed: script body did not match pinned hash"
            elif not body.strip() or len(body.encode("utf-8")) > 65536:
                rc = 126
                stderr_s = "Refused empty or oversized script body"
            else:
                bash_bin = shutil.which("bash") or "/bin/bash"
                tmp_dir = _script_tmp_dir(key_dir)
                tmp_path = ""
                try:
                    fd, tmp_path = tempfile.mkstemp(prefix="mmit-script-", suffix=".sh", dir=tmp_dir)
                    try:
                        os.chmod(tmp_path, 0o700)
                        os.write(fd, body.encode("utf-8"))
                    finally:
                        os.close(fd)
                    p1 = subprocess.run(
                        [bash_bin, "--noprofile", "--norc", tmp_path],
                        capture_output=True,
                        text=True,
                        timeout=timeout_sec,
                        check=False,
                    )
                    rc = int(p1.returncode)
                    stdout_s = (p1.stdout or "")[:16000]
                    stderr_s = (p1.stderr or "")[:8000]
                except subprocess.TimeoutExpired as e:
                    rc = 124
                    stdout_s = (e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or ""))[:16000]
                    stderr_s = ("Script timed out after %ds" % timeout_sec)[:8000]
                except Exception as e:
                    rc = 1
                    stderr_s = "Script execution error: %s" % type(e).__name__
                finally:
                    if tmp_path:
                        try:
                            os.unlink(tmp_path)
                        except OSError:
                            pass
            dur_ms = int((time.time() - t0) * 1000)
            _optional_call(
                server,
                "/api/agent/scripts/report",
                ctx,
                key,
                {"job_id": jid, "exit_code": rc, "stdout": stdout_s, "stderr": stderr_s, "duration_ms": dur_ms},
                "POST",
            )
            handled += 1
    except Exception:
        pass
    return handled


def save_key(path, key):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, key.encode()); os.close(fd)


def hostfw_sync(server, key, ctx):
    """Opt-in host firewall controller (MMIT_HOSTFW=1). Default hosts stay untouched; the server decides
    monitor_only (read-only inventory) vs managed (apply signed rules inside mmit_managed)."""
    if os.environ.get("MMIT_HOSTFW", "").strip().lower() not in ("1", "true", "yes", "on"):
        return
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import hostfw_controller
        r = hostfw_controller.sync(server, key, ctx)
        print(time.strftime("%H:%M:%S"), "host firewall ->", {k: r.get(k) for k in ("status", "mode", "drift")})
    except Exception as e:
        print("host firewall sync failed:", type(e).__name__, e)

def main():
    p = argparse.ArgumentParser(); p.add_argument("--server", required=True); p.add_argument("--token"); p.add_argument("--enroll"); p.add_argument("--key-file", default="/etc/mmit-agent/agent.key")
    p.add_argument("--interval", type=int, default=60); p.add_argument("--once", action="store_true"); p.add_argument("--insecure", action="store_true")
    p.add_argument("--ca-file", help="pinned MMIT certificate (PEM): verify the server against it only; host name not checked (the pin proves the server)")
    p.add_argument("--patch-helper", action="store_true", help="root patch helper (mmit-agent-patch.service only)")
    a = p.parse_args()
    if a.patch_helper: return patch_helper(os.path.dirname(a.key_file) or ".")
    ctx = pinned_context(a.ca_file) if a.ca_file else _insecure_context() if a.insecure else None
    key = a.token
    if not key and os.path.exists(a.key_file): key = open(a.key_file).read().strip()
    if not key:
        if not a.enroll: raise SystemExit("No agent key yet: run once with --enroll <token> from the Matt's Master IT Tool 'Add Agent' wizard")
        try: r = post(a.server, "/api/agent/enroll", dict(ident(), token=a.enroll), ctx)
        except Exception as e: raise SystemExit("MMIT agent enrollment failed: " + explain(a.server, e))
        key = r["agent_key"]; save_key(a.key_file, key)
        print("Enrolled as asset", r["asset_id"])
    key_dir = os.path.dirname(a.key_file) or "."
    n, want_inv = 0, True
    while True:
        path_file = os.path.join(key_dir, "cert-paths.txt")
        body = dict(ident(), cpu=cpu_percent(), mem=mem_percent(), disk=disk_percent(), uptime=uptime(), certs=read_certs(path_file))
        if want_inv or n % INV_EVERY == 0:
            try: body["inventory"] = inventory()
            except Exception as e: print("inventory failed:", type(e).__name__, e)
        want_inv = False; n += 1
        try:
            r = post(a.server, "/api/agent/ingest", body, ctx, key); print(time.strftime("%H:%M:%S"), "->", {k: v for k, v in r.items() if k in ("status", "jobs")})
            if isinstance(r.get("watch_cert_paths"), list):
                try:
                    with open(path_file, "w") as f: f.write("\n".join(str(x) for x in r["watch_cert_paths"] if str(x).startswith("/")))
                except OSError: pass
            if r.get("new_agent_key"): key = r["new_agent_key"]; save_key(a.key_file, key); print("Agent key rotated")
            if r.get("send_inventory"): want_inv = True
            try: send_telemetry(a.server, key, ctx)
            except Exception as e: print("telemetry failed:", type(e).__name__)
            try: poll_service_restarts(a.server, key, ctx)   # 2.5.0: poll every interval (approved jobs only); non-fatal on older servers
            except Exception as e: print("service restart poll failed:", type(e).__name__)
            try: poll_agent_scripts(a.server, key, ctx, key_dir)
            except Exception as e: print("script runner poll failed:", type(e).__name__)
            restart = False
            for job in (r.get("jobs") or [])[:5]:
                try:
                    if job.get("type") == "agent_update":
                        res = self_update(job, os.path.abspath(__file__), lambda pth: fetch_script(a.server, pth, key, ctx))
                    else: res = run_job(job, key_dir)
                except Exception as e: res = {"status": "Failed", "output": "%s: %s" % (type(e).__name__, e)}
                if res is None: res = {"status": "Running", "output": "Handed to the root patch helper; output follows when it finishes."}
                restart = restart or bool(res.pop("restart", False))
                post(a.server, "/api/agent/job-result", dict(res, job_id=job.get("id")), ctx, key)
            for jid, res in patch_results(key_dir):
                post(a.server, "/api/agent/job-result", dict(res, job_id=jid), ctx, key)
            hostfw_sync(a.server, key, ctx)
            if restart:
                print("Agent script replaced; exiting so the service manager starts the new version"); sys.stdout.flush(); sys.exit(0)
        except Exception as e: print("send failed:", e)
        if a.once: break
        time.sleep(a.interval)

if __name__ == "__main__": main()
