"""B-64 Linux parsers: deterministic, per file and per line, with the file and line number of every setting.

Each parser reads a Bundle (never the host) and returns plain data. No regex runs over a whole file; no AI, no network.
Parsers: sshd_config (Include + Match), sysctl (sysctl.conf, sysctl.d precedence, 'sysctl -a'), PAM stacks, pwquality / faillock / pwhistory, auditd.conf, audit rules
(rules.d, audit.rules, 'auditctl -l'), crypto-policies, login.defs, fstab, SELinux config, systemd enablement (symlinks or 'systemctl list-unit-files'), plain key/value files."""
from __future__ import annotations
import fnmatch, posixpath, re, shlex
from .bundle import Bundle

class Setting:
    """One observed setting: where it is and what it says."""
    __slots__ = ("key", "value", "file", "line", "scope", "text")
    def __init__(self, key, value, file, line, scope=None, text=""):
        self.key, self.value, self.file, self.line, self.scope, self.text = key, value, file, line, scope, text
    def cite(self): return (self.file, self.line)
    def __repr__(self): return f"Setting({self.key}={self.value!r} {self.file}:{self.line})"

def _split_comment(s):
    s = s.strip()
    return "" if s.startswith("#") else s

# ---------------------------------------------------------------- sshd_config
SSHD_MULTI = {"hostkey", "port", "listenaddress", "allowusers", "allowgroups", "denyusers", "denygroups", "acceptenv", "setenv", "include", "permitlisten", "permitopen", "match", "subsystem", "authorizedkeysfile"}
SSHD_DEFAULTS = {   # OpenSSH 8.7 (RHEL 9) compiled defaults, used only when neither sshd_config nor 'sshd -T' sets the keyword
    "permitrootlogin": "prohibit-password", "maxauthtries": "6", "clientaliveinterval": "0", "clientalivecountmax": "3", "permitemptypasswords": "no", "ignorerhosts": "yes",
    "hostbasedauthentication": "no", "x11forwarding": "no", "usepam": "no", "strictmodes": "yes", "logingracetime": "120", "loglevel": "INFO", "maxsessions": "10",
    "maxstartups": "10:30:100", "permituserenvironment": "no", "printlastlog": "yes", "gssapiauthentication": "no", "kerberosauthentication": "no", "ignoreuserknownhosts": "no",
    "pubkeyauthentication": "yes", "banner": "none", "x11uselocalhost": "yes", "disableforwarding": "no", "rekeylimit": "default none"}

SSHD_KEYWORDS = set("""acceptenv addressfamily allowagentforwarding allowgroups allowstreamlocalforwarding allowtcpforwarding allowusers authenticationmethods authorizedkeyscommand
authorizedkeyscommanduser authorizedkeysfile authorizedprincipalscommand authorizedprincipalscommanduser authorizedprincipalsfile banner casignaturealgorithms channeltimeout chrootdirectory ciphers
clientalivecountmax clientaliveinterval compression denygroups denyusers disableforwarding disableforwarding exposeauthinfo fingerprinthash forcecommand gatewayports gssapiauthentication
gssapicleanupcredentials gssapikexalgorithms gssapikeyexchange gssapistrictacceptorcheck hostbasedacceptedalgorithms hostbasedauthentication hostbasedusesnamefrompacketonly hostcertificate hostkey
hostkeyagent hostkeyalgorithms ignorerhosts ignoreuserknownhosts include ipqos kbdinteractiveauthentication kerberosauthentication kerberosgetafstoken kerberosorlocalpasswd kerberosticketcleanup
kexalgorithms listenaddress logingracetime loglevel logverbose macs match maxauthtries maxsessions maxstartups modulifile passwordauthentication permitemptypasswords permitlisten permitopen
permitrootlogin permittty permittunnel permituserenvironment permituserrc pidfile port printlastlog printmotd pubkeyacceptedalgorithms pubkeyacceptedkeytypes pubkeyauthentication pubkeyauthoptions
rdomain rekeylimit revokedkeys securitykeyprovider setenv streamlocalbindmask streamlocalbindunlink strictmodes subsystem syslogfacility tcpkeepalive trustedusercakeys unusedconnectiontimeout
usedns usepam versionaddendum x11displayoffset x11forwarding x11uselocalhost xauthlocation challengeresponseauthentication useprivilegeseparation protocol serverkeybits keyregenerationinterval
rsaauthentication rhostsrsaauthentication""".split())

def _sshd_tokens(s):
    """'Keyword arg arg', 'Keyword=arg' or quoted args -> (keyword, [args])."""
    m = re.match(r'^(\S+?)(?:\s*=\s*|\s+)(.*)$', s)
    if not m: return s, []
    try: args = shlex.split(m.group(2), comments=False)
    except ValueError: args = m.group(2).split()
    return m.group(1), args

class Sshd:
    def __init__(self):
        self.entries = []         # Setting(key=lower keyword, value=[args], scope=None | 'User bob' ...) in processing order
        self.files = []           # files read, in order
        self.unresolved = []      # Include targets not in the bundle: (pattern, file, line)
        self.errors = []
    def values(self, kw, scope_global=True):
        return [e for e in self.entries if e.key == kw and ((e.scope is None) == scope_global or not scope_global and e.scope is not None)]
    def effective(self, kw):
        """First global occurrence wins (OpenSSH rule). Returns Setting or None."""
        g = [e for e in self.entries if e.key == kw and e.scope is None]
        return g[0] if g else None
    def match_overrides(self, kw): return [e for e in self.entries if e.key == kw and e.scope is not None]

def parse_sshd(b: Bundle, main="/etc/ssh/sshd_config"):
    doc = Sshd()
    if b.lines(main) is None: return None
    def run(path, scope, depth):
        real = b.file_of(path)
        if depth > 8: doc.errors.append(f"Include nesting too deep at {path}"); return
        if real is None: return
        doc.files.append(real)
        cur = scope
        for n, raw in b.lines(path):
            s = _split_comment(raw)
            if not s: continue
            kw, args = _sshd_tokens(s); k = kw.lower()
            if k == "match":
                crit = " ".join(args)
                cur = None if [a.lower() for a in args] == ["all"] else crit
                doc.entries.append(Setting("match", args, real, n, None, raw)); continue
            if k == "include":
                doc.entries.append(Setting("include", args, real, n, cur, raw))
                for pat in args:
                    full = pat if pat.startswith("/") else posixpath.join("/etc/ssh", pat)
                    hits = sorted(p for p in b.paths(posixpath.dirname(full) + "/") if fnmatch.fnmatchcase(p, full) and "/" not in p[len(posixpath.dirname(full)) + 1:])
                    if not hits and not any(c in pat for c in "*?["): hits = [full] if b.has(full) else []
                    if not hits: doc.unresolved.append((pat, real, n))
                    for h in hits: run(h, cur, depth + 1)
                continue
            doc.entries.append(Setting(k, args, real, n, cur, raw))
    run(main, None, 0)
    known = [e for e in doc.entries if e.key in SSHD_KEYWORDS]
    doc.unknown = [e for e in doc.entries if e.key not in SSHD_KEYWORDS]
    if not known and (doc.unknown or not doc.entries): doc.errors.append("no recognisable sshd_config directive")
    return doc

def parse_sshd_T(b: Bundle):
    """'sshd -T' output (live): {keyword: Setting} with the line of the pseudo file 'cmd:sshd-T'."""
    ls = b.cmd("sshd-T")
    if not ls: return None
    out = {}
    for n, t in ls:
        k, _, v = t.strip().partition(" ")
        if k: out.setdefault(k.lower(), Setting(k.lower(), v.split(), "cmd:sshd-T", n, None, t))
    return out

# ---------------------------------------------------------------- sysctl
SYSCTL_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")

def sysctl_files(b: Bundle):
    """Files in the order 'sysctl --system' applies them: *.conf from the five directories (a file name in an earlier directory masks the same name in a later one),
    sorted by file name, then /etc/sysctl.conf last. Later assignments win."""
    seen, picked = set(), []
    for d in SYSCTL_DIRS:
        for name in b.listdir(d):
            if not name.endswith(".conf") or name in seen: continue
            seen.add(name)
            real = b.file_of(f"{d}/{name}")
            if real is not None: picked.append((name, f"{d}/{name}"))
    picked.sort(key=lambda x: x[0])
    files = [p for _, p in picked]
    if b.file_of("/etc/sysctl.conf") is not None: files.append("/etc/sysctl.conf")
    return files

def parse_sysctl_assignments(b: Bundle):
    """[Setting(key, value, file, line)] in application order (the last one per key wins). Keys are normalised to dotted form."""
    out = []
    for path in sysctl_files(b):
        real = b.file_of(path)
        for n, raw in b.lines(path):
            s = raw.strip()
            if not s or s[0] in "#;": continue
            if "=" not in s: continue
            k, v = s.split("=", 1); k = k.strip().lstrip("-").strip(); v = v.strip()
            if not k: continue
            out.append(Setting(k.replace("/", "."), v, real, n, None, raw))
    return out

def sysctl_effective(assign, key):
    """Last assignment for key; wildcard keys ('net.ipv4.conf.*.rp_filter') match. Returns Setting or None."""
    hit = None
    for a in assign:
        if a.key == key or ("*" in a.key and fnmatch.fnmatchcase(key, a.key)): hit = a
    return hit

def parse_sysctl_runtime(b: Bundle):
    ls = b.cmd("sysctl-a")
    if not ls: return None
    out = {}
    for n, t in ls:
        if "=" in t:
            k, v = t.split("=", 1); out[k.strip()] = Setting(k.strip(), " ".join(v.split()), "cmd:sysctl-a", n, None, t)
    return out

# ---------------------------------------------------------------- PAM
class PamLine:
    __slots__ = ("type", "control", "module", "args", "file", "line", "text", "optional")
    def __init__(self, typ, control, module, args, file, line, text, optional=False):
        self.type, self.control, self.module, self.args, self.file, self.line, self.text, self.optional = typ, control, module, args, file, line, text, optional
    def arg(self, name, default=None):
        for a in self.args:
            if a == name: return True
            if a.startswith(name + "="): return a.split("=", 1)[1]
        return default
    def has(self, name): return self.arg(name) is not None
    def cite(self): return (self.file, self.line)

def parse_pam_file(b: Bundle, path):
    """[PamLine] for one /etc/pam.d file ('@include' and 'include'/'substack' lines are kept as module '@include')."""
    ls = b.lines(path)
    if ls is None: return None
    real = b.file_of(path); out = []; buf = None
    for n, raw in ls:
        s = raw.strip()
        if buf is not None: s = buf[1] + " " + s; n0 = buf[0]; buf = None
        else: n0 = n
        if s.endswith("\\"): buf = (n0, s[:-1].rstrip()); continue
        if not s or s.startswith("#"): continue
        s = re.sub(r"\s+#.*$", "", s)
        if s.startswith("@include"): out.append(PamLine("@include", "", s.split(None, 1)[1] if " " in s else "", [], real, n0, raw)); continue
        m = re.match(r"^(-?)(auth|account|password|session)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$", s)
        if not m: continue
        args = re.findall(r"\[[^\]]*\]|\S+", m.group(5))
        out.append(PamLine(m.group(2), m.group(3), m.group(4), args, real, n0, raw, bool(m.group(1))))
    return out

def parse_kv(b: Bundle, path, sep="=", comment="#"):
    """key = value files (pwquality.conf, faillock.conf, auditd.conf, coredump.conf [Section] aware): [Setting] in file order (last wins)."""
    ls = b.lines(path)
    if ls is None: return None
    real = b.file_of(path); out = []; sect = None
    for n, raw in ls:
        s = raw.strip()
        if not s or s[0] in comment or s[0] == ";": continue
        if s.startswith("[") and s.endswith("]"): sect = s[1:-1]; continue
        if sep in s:
            k, v = s.split(sep, 1)
            out.append(Setting(k.strip().lower() if sep == "=" else k.strip(), v.split("#")[0].strip() if comment == "#" and sep == "=" and not v.strip().startswith('"') else v.strip(), real, n, sect, raw))
        else:
            out.append(Setting(s.lower(), True, real, n, sect, raw))      # bare flag (faillock.conf: even_deny_root, audit, ...)
    return out

def pwquality_settings(b: Bundle):
    """pwquality.conf then pwquality.conf.d/*.conf (later files override); module arguments override both and are handled by the caller."""
    out = {}
    paths = []
    if b.file_of("/etc/security/pwquality.conf"): paths.append("/etc/security/pwquality.conf")
    for nme in b.listdir("/etc/security/pwquality.conf.d"):
        if nme.endswith(".conf"): paths.append("/etc/security/pwquality.conf.d/" + nme)
    for p in paths:
        for s in parse_kv(b, p) or []: out[s.key] = s
    return out, paths

# ---------------------------------------------------------------- auditd
AUDITD_DEFAULTS = {"write_logs": "yes", "log_format": "ENRICHED", "local_events": "yes", "name_format": "NONE", "overflow_action": "SYSLOG", "freq": "50", "max_log_file": "8",
                   "max_log_file_action": "ROTATE", "space_left": "75", "space_left_action": "SYSLOG", "action_mail_acct": "root", "admin_space_left": "50",
                   "admin_space_left_action": "SUSPEND", "disk_full_action": "SUSPEND", "disk_error_action": "SUSPEND", "log_file": "/var/log/audit/audit.log", "flush": "INCREMENTAL_ASYNC"}

def parse_auditd_conf(b: Bundle):
    kv = parse_kv(b, "/etc/audit/auditd.conf")
    if kv is None: return None
    d = {}
    for s in kv: d[s.key] = s
    if not any(k in AUDITD_DEFAULTS or k in ("num_logs", "max_log_file", "tcp_listen_port", "krb5_principal", "distribute_network", "plugin_dir", "q_depth", "priority_boost") for k in d): return None
    return d

class ARule:
    """One audit rule line, normalised. kind: watch | syscall | control."""
    __slots__ = ("kind", "path", "perms", "key", "action", "listname", "arch", "syscalls", "fields", "file", "line", "text", "ctrl", "cmp_fields", "source")
    def __init__(self, **kw):
        for k in self.__slots__: setattr(self, k, kw.get(k))
    def cite(self): return (self.file, self.line)

_AUID_UNSET = {"unset", "-1", "4294967295"}

def parse_audit_rule_line(text, file, line, source="file"):
    s = text.strip()
    if not s or s.startswith("#"): return None
    try: t = shlex.split(s)
    except ValueError: t = s.split()
    r = ARule(kind=None, perms="", syscalls=[], fields=[], cmp_fields=[], file=file, line=line, text=text, source=source, arch=None)
    i = 0; flags = {}
    while i < len(t):
        a = t[i]; nxt = t[i + 1] if i + 1 < len(t) else None
        if a == "-w": r.kind, r.path = "watch", nxt; i += 2
        elif a == "-p": r.perms = nxt or ""; i += 2
        elif a == "-k": r.key = nxt; i += 2
        elif a in ("-a", "-A"):
            r.kind = "syscall"; parts = (nxt or "").split(","); r.action = "never" if "never" in parts else "always"; r.listname = [p for p in parts if p not in ("always", "never")][0] if len([p for p in parts if p not in ("always", "never")]) else "exit"; i += 2
        elif a == "-S":
            for sc in (nxt or "").split(","):
                if sc: r.syscalls.append(sc)
            i += 2
        elif a == "-F":
            m = re.match(r"^([A-Za-z0-9_]+)\s*(>=|<=|!=|=|>|<|&=|&)\s*(.*)$", nxt or "")
            if m:
                f, op, v = m.group(1), m.group(2), m.group(3)
                if f == "arch": r.arch = v
                elif f == "path": r.path = v; r.kind = r.kind or "syscall"
                elif f == "dir": r.path = v; r.fields.append((f, op, v))
                elif f == "perm": r.perms = v
                elif f == "key": r.key = v
                else: r.fields.append((f, op, v))
            i += 2
        elif a == "-C":
            m = re.match(r"^([A-Za-z0-9_]+)\s*(!=|=)\s*(.*)$", nxt or "")
            if m: r.cmp_fields.append((m.group(1), m.group(2), m.group(3)))
            i += 2
        elif a in ("-e", "-f", "-b", "-r", "--backlog_wait_time", "-i", "-c", "-D"):
            r.kind = "control"; r.ctrl = (a, nxt if a in ("-e", "-f", "-b", "-r", "--backlog_wait_time") else ""); i += 2 if a in ("-e", "-f", "-b", "-r", "--backlog_wait_time") else 1
        else: i += 1
    return r if r.kind else None

def parse_audit_rules(b: Bundle):
    """(persistent rules, loaded rules). Persistent = /etc/audit/rules.d/*.rules in file-name order (what augenrules compiles); when rules.d is absent, /etc/audit/audit.rules.
    Loaded = 'auditctl -l' (live only; None for a stored backup)."""
    files = [f"/etc/audit/rules.d/{n}" for n in b.listdir("/etc/audit/rules.d") if n.endswith(".rules")]
    src = "rules.d"
    if not files and b.file_of("/etc/audit/audit.rules"): files, src = ["/etc/audit/audit.rules"], "audit.rules"
    persistent = None
    if files:
        persistent = []
        for f in files:
            real = b.file_of(f)
            for n, t in b.lines(f) or []:
                r = parse_audit_rule_line(t, real, n)
                if r: persistent.append(r)
    loaded = None
    ls = b.cmd("auditctl-l")
    if ls is not None:
        loaded = []
        for n, t in ls:
            if t.strip().lower().startswith("no rules"): continue
            r = parse_audit_rule_line(t, "cmd:auditctl-l", n, "loaded")
            if r: loaded.append(r)
    return persistent, loaded, src, files

# ---------------------------------------------------------------- login.defs, SELinux, crypto-policies, fstab, limits
def parse_login_defs(b: Bundle):
    ls = b.lines("/etc/login.defs")
    if ls is None: return None
    real = b.file_of("/etc/login.defs"); out = {}
    for n, raw in ls:
        s = raw.strip()
        if not s or s.startswith("#"): continue
        p = s.split(None, 1)
        if len(p) == 2: out[p[0].upper()] = Setting(p[0].upper(), p[1].split("#")[0].strip(), real, n, None, raw)
    return out

def parse_selinux(b: Bundle):
    kv = parse_kv(b, "/etc/selinux/config")
    if kv is None: return None
    return {s.key.upper(): Setting(s.key.upper(), s.value, s.file, s.line, None, s.text) for s in kv}

def parse_crypto_policy(b: Bundle):
    """{'config': Setting(policy line) | None, 'state': Setting | None, 'backends': [(name, Entry-kind, target)]}"""
    out = {"config": None, "state": None, "backends": [], "present": False}
    for key, path in (("config", "/etc/crypto-policies/config"), ("state", "/etc/crypto-policies/state/current")):
        for n, t in b.lines(path) or []:
            s = t.strip()
            if s and not s.startswith("#"): out[key] = Setting(key, s, b.file_of(path), n, None, t); out["present"] = True; break
    for nm in b.listdir("/etc/crypto-policies/back-ends"):
        e = b.get("/etc/crypto-policies/back-ends/" + nm)
        out["backends"].append((nm, e.kind, e.target)); out["present"] = True
    cur = b.cmd("crypto-policies-show")
    if cur and cur[0][1].strip(): out["runtime"] = Setting("runtime", cur[0][1].strip(), "cmd:crypto-policies-show", cur[0][0], None, cur[0][1])
    return out

class Mount:
    __slots__ = ("source", "target", "fstype", "options", "file", "line", "text")
    def __init__(self, source, target, fstype, options, file, line, text):
        self.source, self.target, self.fstype, self.options, self.file, self.line, self.text = source, target, fstype, options, file, line, text
    def cite(self): return (self.file, self.line)

def parse_fstab(b: Bundle):
    ls = b.lines("/etc/fstab")
    if ls is None: return None
    real = b.file_of("/etc/fstab"); out = []
    for n, raw in ls:
        s = raw.strip()
        if not s or s.startswith("#"): continue
        f = s.split()
        if len(f) < 4: continue
        out.append(Mount(f[0], f[1], f[2], [o for o in f[3].split(",") if o], real, n, raw))
    return out

def parse_findmnt(b: Bundle):
    ls = b.cmd("findmnt")
    if ls is None: return None
    out = []
    for n, t in ls:
        f = t.split()
        if len(f) >= 4: out.append(Mount(f[1], f[0], f[2], f[3].split(","), "cmd:findmnt", n, t))
    return out

# ---------------------------------------------------------------- systemd enablement
def systemd_state(b: Bundle, unit):
    """('enabled' | 'disabled' | 'masked' | 'unknown', [cites]). Live: 'systemctl list-unit-files'. File backup: wants/ symlinks under /etc/systemd/system and the
    vendor *.wants directories; a mask is a link to /dev/null. 'unknown' when the bundle has no systemd data at all."""
    ls = b.cmd("systemctl-list-unit-files")
    if ls is not None:
        for n, t in ls:
            f = t.split()
            if f and f[0] == unit: return (f[1] if len(f) > 1 else "unknown"), [("cmd:systemctl-list-unit-files", n)]
        return "not-installed", []
    pre = "/etc/systemd/system/"
    if not b.any_under(pre) and not b.any_under("/usr/lib/systemd/system/"): return "unknown", []
    m = b.get(pre + unit)
    if m is not None and m.kind == "link" and m.target == "/dev/null": return "masked", []
    hits = [p for p, e in b.entries.items() if e.kind == "link" and p.endswith("/" + unit) and (".wants/" in p or ".requires/" in p) and p.startswith(("/etc/systemd/system/", "/usr/lib/systemd/system/"))]
    if hits: return "enabled", []
    return "disabled", []
