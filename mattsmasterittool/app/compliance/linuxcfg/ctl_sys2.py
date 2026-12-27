"""B-64 Linux controls, part 2: login.defs and shell profiles, limits, core dumps, auditd.conf, SELinux, crypto-policies, fstab, systemd services, banners."""
from __future__ import annotations
import os
import re
from .core import control, R, S, num, cite_of, RULE_BM
from .bundle import Insufficient
from . import parse as P

# ================================================================ login.defs
LD = "/etc/login.defs"
def _ld(ctx): return ctx.cached("login.defs", lambda: P.parse_login_defs(ctx.b))

def logindefs_rule(rule, key, test, expect, default=None, var=None, vdef=None):
    @control(rule, "login.defs", LD)
    def fn(ctx):
        d = _ld(ctx); s = d.get(key)
        lim = ctx.var(rule, var, vdef) if var else None
        if s is None:
            if default is None: return R("fail", f"{key} is not set in /etc/login.defs (expected {expect(lim) if callable(expect) else expect})", [S(key, None)], [])
            val, found, cites = default, [S(key + " (default)", default)], []
        else: val, found, cites = s.value, [S(key, s.value, s)], [cite_of(s)]
        ok = test(val, lim)
        ex_ = expect(lim) if callable(expect) else expect
        return R("pass" if ok else "fail", f"{key} {val}" + (f" meets {ex_}" if ok else f" does not meet {ex_}"), found, cites)
    return fn

def _umask_ok(val, lim):
    try: v, need = int(str(val), 8), int(str(lim), 8)
    except ValueError: return False
    return (v & need) == need          # at least as restrictive: every bit of the required mask is set

logindefs_rule("accounts_maximum_age_login_defs", "PASS_MAX_DAYS", lambda v, l: num(v) is not None and 0 < num(v) <= num(l), lambda l: f"PASS_MAX_DAYS 1 to {l}", var="var_accounts_maximum_age_login_defs", vdef=365)
logindefs_rule("accounts_minimum_age_login_defs", "PASS_MIN_DAYS", lambda v, l: num(v) is not None and num(v) >= num(l), lambda l: f"PASS_MIN_DAYS at least {l}", var="var_accounts_minimum_age_login_defs", vdef=1)
logindefs_rule("accounts_password_warn_age_login_defs", "PASS_WARN_AGE", lambda v, l: num(v) is not None and num(v) >= num(l), lambda l: f"PASS_WARN_AGE at least {l}", var="var_accounts_password_warn_age_login_defs", vdef=7)
logindefs_rule("accounts_umask_etc_login_defs", "UMASK", lambda v, l: _umask_ok(v, l), lambda l: f"UMASK at least as restrictive as {l}", var="var_accounts_user_umask", vdef="077")
logindefs_rule("set_password_hashing_algorithm_logindefs", "ENCRYPT_METHOD", lambda v, l: str(v).upper() == str(l).upper(), lambda l: f"ENCRYPT_METHOD {l}", var="var_password_hashing_algorithm", vdef="SHA512")
logindefs_rule("accounts_logon_fail_delay", "FAIL_DELAY", lambda v, l: num(v) is not None and num(v) >= num(l), lambda l: f"FAIL_DELAY at least {l}", var="var_accounts_fail_delay", vdef=4)
logindefs_rule("accounts_have_homedir_login_defs", "CREATE_HOME", lambda v, l: str(v).lower() == "yes", "CREATE_HOME yes")

# ---- umask / TMOUT in shell start-up files
def umask_file_rule(rule, path):
    @control(rule, "umask", path)
    def fn(ctx):
        need = str(ctx.var(rule, "var_accounts_user_umask", "077")); hits = []
        for n, t in ctx.b.lines(path) or []:
            m = re.match(r"^\s*umask\s+(?:-S\s+)?([0-7]{3,4})\b", t)
            if m: hits.append((n, m.group(1), t))
        if not hits: return R("fail", f"{path} sets no umask", [S("umask", None)], [])
        bad = [h for h in hits if not _umask_ok(h[1], need)]
        f = [S("umask", h[1], file=ctx.b.file_of(path), line=h[0]) for h in hits]; c = [(ctx.b.file_of(path), h[0]) for h in hits]
        return R("fail" if bad else "pass", (f"umask {bad[0][1]} (line {bad[0][0]}) is less restrictive than {need}" if bad else f"every umask in {path} is at least as restrictive as {need}"), f, c)
umask_file_rule("accounts_umask_etc_bashrc", "/etc/bashrc"); umask_file_rule("accounts_umask_etc_profile", "/etc/profile"); umask_file_rule("accounts_umask_etc_csh_cshrc", "/etc/csh.cshrc")

@control("accounts_tmout", "umask", None)
def _tmout(ctx):
    b = ctx.b; lim = ctx.ivar("accounts_tmout", "var_accounts_tmout", 600)
    files = [p for p in ["/etc/profile", "/etc/bashrc"] if b.file_of(p)] + ["/etc/profile.d/" + n for n in b.listdir("/etc/profile.d") if n.endswith(".sh")]
    if not files: raise Insufficient("/etc/profile and /etc/profile.d are not in the input")
    val = ro = ex_ = None; found, cites = [], []
    for p in files:
        real = b.file_of(p)
        for n, t in b.lines(p) or []:
            s = t.strip()
            if not s or s.startswith("#"): continue
            m = re.match(r"^(?:readonly\s+|typeset\s+-r\s+|declare\s+-r\s+)?(?:export\s+)?TMOUT=(\d+)", s)
            if m:
                val = int(m.group(1)); found.append(S("TMOUT", val, file=real, line=n)); cites.append((real, n))
                if re.match(r"^(readonly|typeset\s+-r|declare\s+-r)\b", s): ro = True
                if re.match(r"^(readonly|typeset\s+-r|declare\s+-r)?\s*export\b", s) or s.startswith("export"): ex_ = True
            elif re.match(r"^(readonly|typeset\s+-r|declare\s+-r)\s+(-x\s+)?TMOUT\b", s): ro = True; cites.append((real, n))
            elif re.match(r"^export\s+(\w+\s+)*TMOUT\b", s): ex_ = True; cites.append((real, n))
    if val is None: return R("fail", "TMOUT is not set in /etc/profile, /etc/bashrc or /etc/profile.d/*.sh", [S("TMOUT", None)], [])
    if not 0 < val <= lim: return R("fail", f"TMOUT={val} is outside 1 to {lim} seconds", found, cites)
    if not ro or not ex_: return R("fail", f"TMOUT={val} is within {lim} seconds but is not marked {'readonly' if not ro else 'export'}, so a user can change it", found, cites)
    return R("pass", f"TMOUT={val} (limit {lim}), readonly and exported", found, cites)

@control("accounts_max_concurrent_login_sessions", "limits", None)
def _maxlogins(ctx):
    b = ctx.b; lim = ctx.ivar("accounts_max_concurrent_login_sessions", "var_accounts_max_concurrent_login_sessions", 10)
    files = [p for p in ["/etc/security/limits.conf"] if b.file_of(p)] + ["/etc/security/limits.d/" + n for n in b.listdir("/etc/security/limits.d") if n.endswith(".conf")]
    if not files: raise Insufficient("/etc/security/limits.conf and limits.d are not in the input")
    hits = []
    for p in files:
        real = b.file_of(p)
        for n, t in b.lines(p) or []:
            f = t.split("#")[0].split()
            if len(f) >= 4 and f[0] == "*" and f[1] in ("hard", "-") and f[2] == "maxlogins": hits.append((real, n, f[3]))
    if not hits: return R("fail", "no '* hard maxlogins N' line in limits.conf or limits.d", [S("maxlogins", None)], [])
    real, n, v = hits[-1]
    ok = num(v) is not None and 0 < num(v) <= lim
    return R("pass" if ok else "fail", f"* hard maxlogins {v}" + (f" is within {lim}" if ok else f" exceeds {lim}"), [S("maxlogins", v, file=real, line=n)], [(real, n)])

# ---- core dumps (systemd-coredump)
def _coredump(rule, key, want):
    @control(rule, "coredump", None)
    def fn(ctx):
        b = ctx.b; paths = [p for p in ["/etc/systemd/coredump.conf"] if b.file_of(p)] + ["/etc/systemd/coredump.conf.d/" + n for n in b.listdir("/etc/systemd/coredump.conf.d") if n.endswith(".conf")]
        if not b.any_under("/etc/systemd/"): raise Insufficient("/etc/systemd/coredump.conf is not in the input")
        hit = None
        for p in paths:
            for s in P.parse_kv(b, p) or []:
                if s.key == key.lower() and s.scope == "Coredump": hit = s
        if hit is None: return R("fail", f"{key} is not set in coredump.conf (the default allows core dump storage)", [S(key, None)], [])
        ok = str(hit.value).lower() == want.lower()
        return R("pass" if ok else "fail", f"{key}={hit.value}" + ("" if ok else f", expected {want}"), [S(key, hit.value, hit)], [cite_of(hit)])
_coredump("coredump_disable_storage", "Storage", "none"); _coredump("coredump_disable_backtraces", "ProcessSizeMax", "0")

# ================================================================ auditd.conf
AC = "/etc/audit/auditd.conf"
def _ac(ctx):
    d = ctx.cached("auditd.conf", lambda: P.parse_auditd_conf(ctx.b))
    if d is None: raise Insufficient("auditd.conf has no recognisable setting")
    return d

def auditd_rule(rule, key, test, expect):
    """test(value_lower_str, ctx) -> True/False/None (None = needs-review)."""
    @control(rule, "auditd.conf", AC)
    def fn(ctx):
        d = _ac(ctx); s = d.get(key)
        if s is None: val, found, cites, src = P.AUDITD_DEFAULTS.get(key), [S(key + " (auditd default)", P.AUDITD_DEFAULTS.get(key))], [], " (not set; auditd default)"
        else: val, found, cites, src = s.value, [S(key, s.value, s)], [cite_of(s)], ""
        if val is None: return R("fail", f"{key} is not set", found, cites)
        ok = test(str(val).strip().lower(), ctx); ex_ = expect(ctx) if callable(expect) else expect
        if ok is None: return R("review", f"{key} = {val}{src}: cannot be compared with the limit from this input ({ex_})", found, cites)
        return R("pass" if ok else "fail", f"{key} = {val}{src}" + (f" meets {ex_}" if ok else f" does not meet {ex_}"), found, cites)
    return fn

def _pct(v):
    m = re.fullmatch(r"(\d+)\s*%", v); return int(m.group(1)) if m else None
_in = lambda *vals: (lambda v, c: v in vals)
auditd_rule("auditd_data_disk_error_action_stig", "disk_error_action", _in("syslog", "single", "halt"), "disk_error_action syslog, single or halt")
auditd_rule("auditd_data_disk_error_action", "disk_error_action", _in("syslog", "single", "halt"), "disk_error_action syslog, single or halt")
auditd_rule("auditd_data_disk_full_action_stig", "disk_full_action", _in("single", "halt"), "disk_full_action single or halt")
auditd_rule("auditd_data_disk_full_action", "disk_full_action", _in("single", "halt"), "disk_full_action single or halt")
auditd_rule("auditd_data_retention_action_mail_acct", "action_mail_acct", lambda v, c: v == str(c.var("auditd_data_retention_action_mail_acct", "var_auditd_action_mail_acct", "root")).lower(), "action_mail_acct = the profile account")
auditd_rule("auditd_data_retention_admin_space_left_action", "admin_space_left_action", _in("single", "halt"), "admin_space_left_action single or halt")
auditd_rule("auditd_data_retention_admin_space_left_percentage", "admin_space_left", lambda v, c: (lambda p: None if p is None else p >= c.ivar("auditd_data_retention_admin_space_left_percentage", "var_auditd_admin_space_left_percentage", 5))(_pct(v)), "admin_space_left at least the profile percentage")
auditd_rule("auditd_data_retention_max_log_file", "max_log_file", lambda v, c: num(v) is not None and num(v) >= c.ivar("auditd_data_retention_max_log_file", "var_auditd_max_log_file", 6), "max_log_file at least the profile size (MB)")
auditd_rule("auditd_data_retention_max_log_file_action", "max_log_file_action", _in("rotate", "keep_logs"), "max_log_file_action rotate or keep_logs")
auditd_rule("auditd_data_retention_max_log_file_action_stig", "max_log_file_action", _in("rotate"), "max_log_file_action rotate")
auditd_rule("auditd_data_retention_space_left_action", "space_left_action", lambda v, c: v in (("email", "exec") if c.profile == "stig" else ("email", "exec", "single", "halt")), "space_left_action email (or exec)")
auditd_rule("auditd_data_retention_space_left_percentage", "space_left", lambda v, c: (lambda p: None if p is None else p >= c.ivar("auditd_data_retention_space_left_percentage", "var_auditd_space_left_percentage", 25))(_pct(v)), "space_left at least the profile percentage")
auditd_rule("auditd_freq", "freq", lambda v, c: num(v) is not None and num(v) == c.ivar("auditd_freq", "var_auditd_freq", 100), "freq at the profile value")
auditd_rule("auditd_local_events", "local_events", _in("yes"), "local_events yes")
auditd_rule("auditd_log_format", "log_format", _in("enriched"), "log_format ENRICHED")
auditd_rule("auditd_name_format", "name_format", lambda v, c: v in [x.strip().lower() for x in str(c.var("auditd_name_format", "var_auditd_name_format", "hostname|fqd|numeric")).split("|")], "name_format of the profile list")
auditd_rule("auditd_overflow_action", "overflow_action", _in("syslog", "single", "halt"), "overflow_action syslog, single or halt")
auditd_rule("auditd_write_logs", "write_logs", _in("yes"), "write_logs yes")

@control("auditd_audispd_configure_sufficiently_large_partition", "auditd.conf", AC)
def _audit_part(ctx):
    """Judgement item: log volume against partition size. Evidence: log_file, max_log_file, num_logs, space_left, and the fstab / findmnt entry of the log directory."""
    d = _ac(ctx); found, cites = [], []
    for k in ("log_file", "max_log_file", "num_logs", "space_left", "admin_space_left"):
        if k in d: found.append(S(k, d[k].value, d[k])); cites.append(cite_of(d[k]))
    lf = d["log_file"].value if "log_file" in d else P.AUDITD_DEFAULTS["log_file"]
    mounts = (ctx.cached("fstab", lambda: P.parse_fstab(ctx.b)) or []) + (ctx.cached("findmnt", lambda: P.parse_findmnt(ctx.b)) or [])
    best = None
    for m in mounts:
        if lf.startswith(m.target.rstrip("/") + "/") and (best is None or len(m.target) > len(best.target)): best = m
    if best is not None and best.target != "/": found.append(S("mount of " + lf, f"{best.source} {best.target}", file=best.file, line=best.line)); cites.append(cite_of(best))
    sep = best is not None and best.target not in ("/",)
    return R("review", f"audit log {lf} " + ("is on its own filesystem " + best.target if sep else "shares the root filesystem or the mount is unknown") + "; whether the space is enough for the log volume is a person's judgement (see df and the audit.log growth rate)", found, cites)

# ================================================================ SELinux
SEL = "/etc/selinux/config"
def _sel(ctx): return ctx.cached("selinux", lambda: P.parse_selinux(ctx.b))

@control("selinux_state", "selinux", SEL)
def _sel_state(ctx):
    d = _sel(ctx); want = str(ctx.var("selinux_state", "var_selinux_state", "enforcing")).lower(); s = d.get("SELINUX")
    if s is None: return R("fail", "SELINUX is not set in /etc/selinux/config", [S("SELINUX", None)], [])
    found, cites = [S("SELINUX", s.value, s)], [cite_of(s)]
    ok = str(s.value).lower() == want
    ge = ctx.b.cmd("getenforce")
    if ge:
        rt = ge[0][1].strip(); found.append(S("getenforce", rt, file="cmd:getenforce", line=ge[0][0])); cites.append(("cmd:getenforce", ge[0][0]))
        if ok and rt.lower() != want: return R("fail", f"configured SELINUX={s.value} but the running mode is {rt}", found, cites)
    return R("pass" if ok else "fail", f"SELINUX={s.value}" + ("" if ok else f", expected {want}") + ("" if ge else " (running mode not collected)"), found, cites)

@control("selinux_policytype", "selinux", SEL)
def _sel_type(ctx):
    d = _sel(ctx); want = str(ctx.var("selinux_policytype", "var_selinux_policy_name", "targeted")).lower(); s = d.get("SELINUXTYPE")
    if s is None: return R("fail", "SELINUXTYPE is not set in /etc/selinux/config", [S("SELINUXTYPE", None)], [])
    ok = str(s.value).lower() == want
    return R("pass" if ok else "fail", f"SELINUXTYPE={s.value}" + ("" if ok else f", expected {want}"), [S("SELINUXTYPE", s.value, s)], [cite_of(s)])

@control("selinux_not_disabled", "selinux", None)
def _sel_not_disabled(ctx):
    b = ctx.b; found, cites, seen = [], [], False
    srcs = [("/etc/default/grub", "GRUB_CMDLINE_LINUX")] + [("/boot/loader/entries/" + n, "options") for n in b.listdir("/boot/loader/entries") if n.endswith(".conf")]
    for p, k in srcs:
        for n, t in b.lines(p) or []:
            seen = True
            s = t.strip()
            if s.startswith(k) and re.search(r"(^|[\s\"'=])(selinux|enforcing)=0\b", s): found.append(S(k, "selinux=0 or enforcing=0", file=b.file_of(p), line=n)); cites.append((b.file_of(p), n))
    sel = ctx.cached("selinux", lambda: P.parse_selinux(b))
    if sel and str(sel.get("SELINUX").value if sel.get("SELINUX") else "").lower() == "disabled":
        s = sel["SELINUX"]; found.append(S("SELINUX", s.value, s)); cites.append(cite_of(s))
    if found: return R("fail", "SELinux is disabled on the kernel command line or in /etc/selinux/config", found, cites)
    if not seen: return R("review", "no kernel command line (/etc/default/grub or /boot/loader/entries) in the input, so a disable flag cannot be ruled out", [], [])
    return R("pass", "no selinux=0 or enforcing=0 on the kernel command line and SELINUX is not 'disabled'", [S("kernel cmdline", "no selinux=0/enforcing=0")], [])

@control("selinux_all_devicefiles_labeled", "selinux", None)
def _sel_dev(ctx):
    return R("review", "unlabeled device files can only be found with 'find / -context *:device_t:*' on the running host; a file backup cannot show them (live pull evidence or a person's attestation)", [], [])

# ================================================================ crypto-policies
CP = ("/etc/crypto-policies/config", "/etc/crypto-policies/state/current", "cmd:crypto-policies-show")
def _cp(ctx): return ctx.cached("crypto", lambda: P.parse_crypto_policy(ctx.b))

@control("configure_crypto_policy", "crypto", CP)
def _crypto(ctx):
    cp = _cp(ctx); s = cp["config"] or cp.get("runtime") or cp["state"]
    if s is None: raise Insufficient("no crypto-policies config or state in the input")
    want = str(ctx.var("configure_crypto_policy", "var_system_crypto_policy", "FIPS" if ctx.profile == "stig" else "DEFAULT")).upper()
    base = s.value.split(":")[0].upper(); subs = s.value.split(":")[1:]
    found, cites = [S("crypto policy", s.value, s)], [cite_of(s)]
    ok = base == want if ctx.profile == "stig" else base in ("DEFAULT", "FUTURE", "FIPS")
    if cp["config"] and cp["state"] and cp["config"].value.strip().upper() != cp["state"].value.strip().upper():
        found.append(S("generated state", cp["state"].value, cp["state"])); cites.append(cite_of(cp["state"]))
        return R("fail", f"crypto-policies config is {cp['config'].value} but the generated state is {cp['state'].value}; run update-crypto-policies", found, cites)
    why = f"system crypto policy {s.value}" + (f" (sub-policies {', '.join(subs)})" if subs else "")
    return R("pass" if ok else "fail", why + ("" if ok else (f", expected {want}" if ctx.profile == "stig" else ", LEGACY and unknown policies are not allowed")), found, cites)

@control("crypto_policy_not_overridden", "crypto", ("/etc/crypto-policies/back-ends/",))
def _crypto_over(ctx):
    cp = _cp(ctx); b = ctx.b
    if not cp["backends"]: raise Insufficient("/etc/crypto-policies/back-ends is not in the input")
    bad, ok, cites = [], [], []
    for nm, kind, tgt in cp["backends"]:
        path = "/etc/crypto-policies/back-ends/" + nm
        if kind == "link" and tgt and tgt.startswith("/usr/share/crypto-policies/"): ok.append(nm)
        elif nm == "nss.config" and kind == "file": ok.append(nm)          # a generated file by design
        else: bad.append((nm, kind, tgt)); cites.append((path, 0))
    found = [S("back-end " + nm, "regular file" if kind == "file" else f"-> {tgt}", file="/etc/crypto-policies/back-ends/" + nm) for nm, kind, tgt in bad]
    if bad: return R("fail", "back-end(s) are not links into /usr/share/crypto-policies, so the system policy is overridden: " + ", ".join(n for n, _, _ in bad), found, cites)
    return R("pass", f"every one of the {len(ok)} back-end files is a link into /usr/share/crypto-policies (nss.config is generated by design)", [S("back-ends", f"{len(ok)} linked")], [])

# ================================================================ fstab mount options
FS = "/etc/fstab"
def _fstab(ctx): return ctx.cached("fstab", lambda: P.parse_fstab(ctx.b))
_REMOTE = ("nfs", "nfs4", "cifs", "smb3", "smbfs", "glusterfs", "ceph", "lustre", "afs", "9p", "fuse.sshfs")
_PSEUDO = ("swap", "none", "proc", "sysfs", "devpts", "tmpfs", "devtmpfs", "cgroup", "cgroup2", "bind")

def mount_rule(rule, target, opt, must_exist=False):
    @control(rule, "fstab", FS)
    def fn(ctx):
        ms = [m for m in _fstab(ctx) if m.target.rstrip("/") == target.rstrip("/")]
        if not ms:
            tmpmount = target in (os.path.join(os.sep, "tmp"),) and ctx.b.any_under("/etc/systemd/system/") and any(p.endswith(os.sep + "tmp.mount") for p in ctx.b.paths("/etc/systemd/system/"))
            if tmpmount: return R("review", f"{target} has no /etc/fstab entry but systemd tmp.mount is enabled; its options live in the unit or a drop-in, which is not in this input", [], [])
            if must_exist: return R("fail", f"no /etc/fstab entry for {target}, so {opt} is not set persistently", [S(target, None)], [])
            return R("na", f"{target} is not a separate filesystem in /etc/fstab (the rule applies to a separate partition)", [], [])
        m = ms[-1]; ok = opt in m.options
        return R("pass" if ok else "fail", f"{target} mounted with {','.join(m.options)}" + (f" ({opt} present)" if ok else f": {opt} is missing"), [S(target, ",".join(m.options), file=m.file, line=m.line)], [m.cite()])
    return fn
for _t, _n, _must in [(os.path.join(os.sep, "tmp"), "tmp", True), (os.path.join(os.sep, "var", "tmp"), "var_tmp", False), ("/home", "home", False), ("/var", "var", False), ("/var/log", "var_log", False), ("/var/log/audit", "var_log_audit", False),
                      (os.path.join(os.sep, "dev", "shm"), "dev_shm", True), ("/boot", "boot", False), ("/boot/efi", "boot_efi", False)]:
    for _o in ("nodev", "nosuid", "noexec"):
        if f"mount_option_{_n}_{_o}" in RULE_BM: mount_rule(f"mount_option_{_n}_{_o}", _t, _o, _must)

def _class_rule(rule, select, opt, none_verdict, what):
    @control(rule, "fstab", FS)
    def fn(ctx):
        sel = [m for m in _fstab(ctx) if select(m)]
        if not sel: return R(none_verdict, f"no {what} in /etc/fstab", [], [])
        bad = [m for m in sel if opt not in m.options]
        f = [S(m.target, ",".join(m.options), file=m.file, line=m.line) for m in sel]
        return R("fail" if bad else "pass", (f"{what} without {opt}: " + ", ".join(m.target for m in bad)) if bad else f"all {len(sel)} {what} have {opt}", f, [m.cite() for m in (bad or sel)])
for _o in ("nodev", "nosuid", "noexec"):
    _class_rule(f"mount_option_{_o}_remote_filesystems", lambda m: m.fstype in _REMOTE, _o, "na", "remote filesystems")
    _class_rule(f"mount_option_{_o}_removable_partitions", lambda m: bool(re.match(r"^(/dev/(cdrom|sr\d|fd\d|usb)|/dev/disk/by-id/usb)", m.source)) or m.target.startswith("/media"), _o, "pass", "removable-media mounts")
_class_rule("mount_option_nodev_nonroot_local_partitions", lambda m: m.target.startswith("/") and m.target != "/" and m.fstype not in _PSEUDO and m.fstype not in _REMOTE and m.target != "swap", "nodev", "pass", "non-root local partitions")

# ================================================================ systemd services
def service_rule(rule, unit, want):
    @control(rule, "services", None)
    def fn(ctx):
        st, cites = P.systemd_state(ctx.b, unit)
        if st == "unknown": return R("review", f"no systemd data (/etc/systemd/system or 'systemctl list-unit-files') in this input; {unit} state cannot be decided", [], [])
        links = [(p, 0) for p, e in ctx.b.entries.items() if e.kind == "link" and p.endswith("/" + unit) and ".wants/" in p]
        found = [S(unit, st, file=(cites[0][0] if cites else None), line=(cites[0][1] if cites else None))]
        c = cites or links[:2] or ([("/etc/systemd/system/" + unit, 0)] if ctx.b.has("/etc/systemd/system/" + unit) else [])
        ok = st in ("enabled", "enabled-runtime") if want == "enabled" else st in ("disabled", "masked", "masked-runtime", "not-installed", "static", "indirect")
        return R("pass" if ok else "fail", f"{unit} is {st}" + ("" if ok else f", expected {want}"), found, c)
    return fn
for _r, _u, _w in [("service_auditd_enabled", "auditd.service", "enabled"), ("service_autofs_disabled", "autofs.service", "disabled"), ("service_avahi-daemon_disabled", "avahi-daemon.service", "disabled"),
                   ("service_bluetooth_disabled", "bluetooth.service", "disabled"), ("service_chronyd_enabled", "chronyd.service", "enabled"), ("service_crond_enabled", "crond.service", "enabled"),
                   ("service_cups_disabled", "cups.service", "disabled"), ("service_debug-shell_disabled", "debug-shell.service", "disabled"), ("service_dnsmasq_disabled", "dnsmasq.service", "disabled"),
                   ("service_fapolicyd_enabled", "fapolicyd.service", "enabled"), ("service_firewalld_enabled", "firewalld.service", "enabled"), ("service_kdump_disabled", "kdump.service", "disabled"),
                   ("service_nfs_disabled", "nfs-server.service", "disabled"), ("service_nftables_disabled", "nftables.service", "disabled"), ("service_pcscd_enabled", "pcscd.socket", "enabled"),
                   ("service_rpcbind_disabled", "rpcbind.service", "disabled"), ("service_rsyslog_enabled", "rsyslog.service", "enabled"), ("service_sshd_enabled", "sshd.service", "enabled"),
                   ("service_systemd-journald_enabled", "systemd-journald.service", "enabled"), ("service_usbguard_enabled", "usbguard.service", "enabled")]:
    service_rule(_r, _u, _w)

# ================================================================ banners
def _norm_ws(lines): return re.sub(r"\s+", " ", " ".join(t for _, t in lines)).strip()

@control("banner_etc_issue", "banner", "/etc/issue")
def _banner(ctx):
    ls = ctx.b.lines("/etc/issue"); rx = str(ctx.var("banner_etc_issue", "login_banner_text", ""))
    if not rx: return R("review", "no login banner text is configured for this profile (set the login_banner_text parameter)", [], [])
    real = ctx.b.file_of("/etc/issue"); txt = chr(10).join(t for _, t in ls)
    try: ok = bool(re.search(rx, txt, re.M)) or bool(re.search(rx, _norm_ws(ls)))
    except re.error: return R("review", "the configured login banner pattern is not a valid regular expression", [], [])
    found = [S("/etc/issue", f"{len(ls)} line(s)" + (", matches the approved banner" if ok else ""), file=real, line=ls[0][0] if ls else None)]
    cites = [(real, n) for n, _ in ls[:3]]
    return R("pass" if ok else "fail", "/etc/issue holds the approved login banner" if ok else "/etc/issue does not match the approved login banner text", found, cites)

def _banner_cis(rule, path):
    @control(rule, "banner", path)
    def fn(ctx):
        ls = ctx.b.lines(path); real = ctx.b.file_of(path)
        os_id = None
        for n, t in ctx.b.lines("/etc/os-release") or []:
            m = re.match(r'^ID="?([^"\s]+)', t)
            if m: os_id = m.group(1).lower()
        bad = [(n, t) for n, t in ls if re.search(r"\\[mrsv]", t) or (os_id and re.search(r"\b" + re.escape(os_id) + r"\b", t, re.I))]
        if bad: return R("fail", f"{path} line {bad[0][0]} shows OS or kernel information (\\m \\r \\s \\v escape or the OS name)", [S(path, bad[0][1], file=real, line=bad[0][0])], [(real, n) for n, _ in bad])
        return R("pass", f"{path} has {len(ls)} line(s) and no OS or kernel information", [S(path, f"{len(ls)} line(s)", file=real, line=ls[0][0] if ls else None)], [(real, ls[0][0])] if ls else [])
for _r, _p in [("banner_etc_issue_cis", "/etc/issue"), ("banner_etc_issue_net_cis", "/etc/issue.net"), ("banner_etc_motd_cis", "/etc/motd")]: _banner_cis(_r, _p)
