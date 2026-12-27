"""B-64 Linux controls, part 4: audit rules (rules.d, audit.rules, 'auditctl -l'). The rule file is parsed line by line into normalised watches and syscall
rules; a control passes only when every required architecture and every syscall or path is covered by a rule that also has the required auid conditions."""
from __future__ import annotations
import posixpath
from .core import control, R, S, num, cite_of
from .bundle import Insufficient
from . import parse as P

ANCHOR = ("/etc/audit/rules.d/", "/etc/audit/audit.rules")
def _rules(ctx):
    def load():
        pers, loaded, src, files = P.parse_audit_rules(ctx.b)
        return pers, loaded, src, files
    pers, loaded, src, files = ctx.cached("audit-rules", load)
    if pers is None and loaded is None: raise Insufficient("no audit rules (/etc/audit/rules.d, /etc/audit/audit.rules or 'auditctl -l') in the input")
    return pers, loaded

def _uid_min(ctx):
    d = ctx.cached("login.defs", lambda: P.parse_login_defs(ctx.b))
    return int(num(d["UID_MIN"].value)) if d and "UID_MIN" in d and num(d["UID_MIN"].value) else 1000

def _np(p): return posixpath.normpath(p) if p else p
_USR = lambda p: _np(p).replace("/bin/", "/usr/bin/", 1) if _np(p).startswith("/bin/") else (_np(p).replace("/sbin/", "/usr/sbin/", 1) if _np(p).startswith("/sbin/") else _np(p))

def _auid_ok(r, uid_min, need):
    if not need: return True
    ge = any(f == "auid" and op == ">=" and num(v) is not None and num(v) <= uid_min for f, op, v in r.fields)
    unset = any(f == "auid" and op == "!=" and v in P._AUID_UNSET for f, op, v in r.fields)
    return ge and unset

def find_watch(rules, paths, need_perms):
    """Any watch (-w) or '-F path= -F perm=' rule on one of the paths whose permission set holds every needed letter."""
    want = {_np(p) for p in paths}
    for r in rules:
        if r.kind in ("watch", "syscall") and r.path and _np(r.path) in want and r.action != "never":
            perms = r.perms or ("rwxa" if r.kind == "watch" else "")
            if set(need_perms) <= set(perms): return r
    return None

def find_syscall(rules, name, arch, uid_min, need_auid, exit_=None, predicate=None):
    for r in rules:
        if r.kind != "syscall" or r.action == "never" or r.path: continue
        if r.listname not in ("exit", "entry", "always"): continue
        if not (r.arch == arch or (r.arch is None and arch == "b64")): continue
        if name not in r.syscalls and "all" not in r.syscalls: continue
        if not _auid_ok(r, uid_min, need_auid): continue
        if exit_ and not any(f == "exit" and op == "=" and v == exit_ for f, op, v in r.fields): continue
        if predicate and not predicate(r): continue
        return r
    return None

def watch_rule(rule, paths, perms, what):
    @control(rule, "audit", ANCHOR)
    def fn(ctx):
        pers, loaded = _rules(ctx); cites = []; found = []
        r = find_watch(pers, paths, perms) if pers is not None else None
        if pers is not None and r is None: return R("fail", f"no audit rule watches {' or '.join(paths)} for '{perms}' ({what})", [S("watch " + paths[0], None)], [])
        if r is not None: found.append(S("watch " + _np(r.path), f"-p {r.perms or 'rwxa'}", file=r.file, line=r.line)); cites.append(r.cite())
        if loaded is not None:
            l = find_watch(loaded, paths, perms)
            if l is None: return R("fail", f"the rule is in rules.d but is not loaded in the running audit configuration (auditctl -l); run augenrules --load", found, cites)
            found.append(S("loaded", f"-p {l.perms or 'rwxa'}", l)); cites.append(l.cite())
        return R("pass", f"{_np((r or l).path)} is watched for {''.join(sorted(set((r or l).perms or 'rwxa')))} ({what})" + ("" if pers is not None else " (loaded rules only)"), found, cites)
    return fn

def syscall_rule(rule, names, what, auid=True, arches=("b32", "b64"), exit_list=None, extra=None):
    @control(rule, "audit", ANCHOR)
    def fn(ctx):
        pers, loaded = _rules(ctx); um = _uid_min(ctx); found, cites, missing = [], [], []
        sets = [("rules.d", pers)] + ([("loaded", loaded)] if loaded is not None else [])
        for label, rs in sets:
            if rs is None: continue
            for nm in names:
                for arch in arches:
                    for ex_ in (exit_list or [None]):
                        r = find_syscall(rs, nm, arch, um, auid, ex_, extra)
                        tag = f"{nm} {arch}" + (f" exit={ex_}" if ex_ else "")
                        if r is None: missing.append(f"{tag}" + (" (not loaded)" if label == "loaded" else ""))
                        else:
                            found.append(S(f"{tag} ({label})", f"-S {','.join(r.syscalls)}" + (f" auid>={um}" if auid else ""), r)); cites.append(r.cite())
        if missing:
            return R("fail", f"missing audit coverage for {what}: " + ", ".join(sorted(set(missing))) + (f" (needs auid>={um} and auid!=unset)" if auid else ""), found or [S("syscall " + ",".join(names), None)], cites)
        return R("pass", f"{what} is audited for " + ", ".join(sorted({f'{nm}/{a}' for nm in names for a in arches})), found, cites)
    return fn

def path_exec_rule(rule, path, what):
    @control(rule, "audit", ANCHOR)
    def fn(ctx):
        pers, loaded = _rules(ctx); um = _uid_min(ctx); want = _USR(path)
        def look(rs):
            for r in rs:
                if r.kind == "syscall" and r.action != "never" and r.path and _USR(r.path) == want and "x" in (r.perms or "") and _auid_ok(r, um, True): return r
        found, cites = [], []
        for label, rs in [("rules.d", pers)] + ([("loaded", loaded)] if loaded is not None else []):
            if rs is None: continue
            r = look(rs)
            if r is None: return R("fail", f"no '-F path={path} -F perm=x -F auid>={um} -F auid!=unset' rule" + ("" if label == "rules.d" else " is loaded") + f" ({what})", found or [S("exec " + path, None)], cites)
            found.append(S(f"exec {want} ({label})", f"-F perm={r.perms}", r)); cites.append(r.cite())
        return R("pass", f"execution of {want} is audited ({what})", found, cites)
    return fn

# ---- watches: (rule, paths, perms, what)
W = [("audit_rules_usergroup_modification_group", ["/etc/group"], "wa"), ("audit_rules_usergroup_modification_gshadow", ["/etc/gshadow"], "wa"),
     ("audit_rules_usergroup_modification_nsswitch_conf", ["/etc/nsswitch.conf"], "wa"), ("audit_rules_usergroup_modification_opasswd", ["/etc/security/opasswd"], "wa"),
     ("audit_rules_usergroup_modification_pam_conf", ["/etc/pam.conf"], "wa"), ("audit_rules_usergroup_modification_pamd", ["/etc/pam.d"], "wa"),
     ("audit_rules_usergroup_modification_passwd", ["/etc/passwd"], "wa"), ("audit_rules_usergroup_modification_shadow", ["/etc/shadow"], "wa"),
     ("audit_rules_sudoers", ["/etc/sudoers"], "wa"), ("audit_rules_sudoers_d", ["/etc/sudoers.d"], "wa"),
     ("audit_rules_login_events_faillock", ["/var/log/faillock"], "wa"), ("audit_rules_login_events_lastlog", ["/var/log/lastlog"], "wa"),
     ("audit_rules_session_events_utmp", ["/var/run/utmp", "/run/utmp"], "wa"), ("audit_rules_session_events_wtmp", ["/var/log/wtmp"], "wa"), ("audit_rules_session_events_btmp", ["/var/log/btmp"], "wa"),
     ("audit_rules_mac_modification", ["/etc/selinux"], "wa"), ("audit_rules_mac_modification_usr_share", ["/usr/share/selinux"], "wa"),
     ("audit_rules_time_watch_localtime", ["/etc/localtime"], "wa"),
     ("audit_rules_networkconfig_modification_hostname_file", ["/etc/hostname"], "wa"), ("audit_rules_networkconfig_modification_network_scripts", ["/etc/sysconfig/network-scripts"], "wa"),
     ("audit_rules_networkconfig_modification_networkmanager", ["/etc/NetworkManager"], "wa")]
for _r, _p, _perm in W: watch_rule(_r, _p, _perm, _r.replace("audit_rules_", "").replace("_", " "))

@control("audit_rules_sysadmin_actions", "audit", ANCHOR)
def _sysadmin(ctx):
    pers, loaded = _rules(ctx); found, cites, miss = [], [], []
    for rs in [x for x in (pers, loaded) if x is not None]:
        for p in ("/etc/sudoers", "/etc/sudoers.d"):
            r = find_watch(rs, [p], "wa")
            if r is None: miss.append(p)
            else: found.append(S("watch " + p, f"-p {r.perms}", r)); cites.append(r.cite())
    if miss: return R("fail", "sudoers changes are not fully audited; no 'wa' watch for " + ", ".join(sorted(set(miss))), found, cites)
    return R("pass", "/etc/sudoers and /etc/sudoers.d are watched for writes and attribute changes", found, cites)

@control("audit_rules_networkconfig_modification", "audit", ANCHOR)
def _netconf(ctx):
    pers, loaded = _rules(ctx); um = _uid_min(ctx); found, cites, miss = [], [], []
    for rs in [x for x in (pers, loaded) if x is not None]:
        for nm in ("sethostname", "setdomainname"):
            for arch in ("b32", "b64"):
                r = find_syscall(rs, nm, arch, um, False)
                if r is None: miss.append(f"{nm} {arch}")
                else: found.append(S(f"{nm} {arch}", "audited", r)); cites.append(r.cite())
        for p in ("/etc/issue", "/etc/issue.net", "/etc/hosts"):
            r = find_watch(rs, [p], "wa")
            if r is None: miss.append("watch " + p)
            else: found.append(S("watch " + p, f"-p {r.perms}", r)); cites.append(r.cite())
    if miss: return R("fail", "network environment changes are not fully audited: " + ", ".join(sorted(set(miss))), found, cites)
    return R("pass", "sethostname, setdomainname and the issue/hosts files are audited", found, cites)

# ---- syscalls
_AUID = dict(auid=True)
for _n in ("chmod", "fchmod", "fchmodat", "chown", "fchown", "fchownat", "lchown", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr"):
    syscall_rule(f"audit_rules_dac_modification_{_n}", [_n], f"{_n} (discretionary access control changes)")
syscall_rule("audit_rules_dac_modification_umount", ["umount"], "umount", arches=("b32",))
syscall_rule("audit_rules_dac_modification_umount2", ["umount2"], "umount2")
for _n in ("rename", "renameat", "rmdir", "unlink", "unlinkat"):
    syscall_rule(f"audit_rules_file_deletion_events_{_n}", [_n], f"{_n} (file deletion)")
for _n in ("creat", "ftruncate", "open", "open_by_handle_at", "openat", "truncate"):
    syscall_rule(f"audit_rules_unsuccessful_file_modification_{_n}", [_n], f"{_n} (failed access, EACCES and EPERM)", exit_list=["-EACCES", "-EPERM"])
for _n in ("create", "delete", "finit", "init", "query"):
    syscall_rule(f"audit_rules_kernel_module_loading_{_n}", [_n + "_module"], f"{_n}_module", auid=False)
syscall_rule("audit_rules_time_adjtimex", ["adjtimex"], "adjtimex", auid=False)
syscall_rule("audit_rules_time_settimeofday", ["settimeofday"], "settimeofday", auid=False)
syscall_rule("audit_rules_time_clock_settime", ["clock_settime"], "clock_settime", auid=False)
syscall_rule("audit_rules_media_export", ["mount"], "mount (media export)")
syscall_rule("audit_rules_suid_privilege_function", ["execve"], "execve with uid != euid / gid != egid (privileged executables)", auid=False,
             extra=lambda r: any(f == "euid" and v == "0" for f, op, v in r.fields) or any(f == "egid" and v == "0" for f, op, v in r.fields))
syscall_rule("audit_rules_suid_auid_privilege_function", ["execve"], "execve run as another user", auid=False,
             extra=lambda r: any(f in ("auid",) and op == "!=" and v in P._AUID_UNSET for f, op, v in r.fields) and any(c[0] in ("euid", "uid") and c[1] == "!=" for c in r.cmp_fields))

# ---- executables by path
for _r, _p in [("chacl", "/usr/bin/chacl"), ("chcon", "/usr/bin/chcon"), ("semanage", "/usr/sbin/semanage"), ("setfacl", "/usr/bin/setfacl"), ("setfiles", "/usr/sbin/setfiles"), ("setsebool", "/usr/sbin/setsebool")]:
    path_exec_rule(f"audit_rules_execution_{_r}", _p, f"execution of {_r}")
for _r, _p in [("chage", "/usr/bin/chage"), ("chsh", "/usr/bin/chsh"), ("crontab", "/usr/bin/crontab"), ("gpasswd", "/usr/bin/gpasswd"), ("kmod", "/usr/bin/kmod"), ("mount", "/usr/bin/mount"),
               ("newgrp", "/usr/bin/newgrp"), ("pam_timestamp_check", "/usr/sbin/pam_timestamp_check"), ("passwd", "/usr/bin/passwd"), ("postdrop", "/usr/sbin/postdrop"), ("postqueue", "/usr/sbin/postqueue"),
               ("ssh_agent", "/usr/bin/ssh-agent"), ("ssh_keysign", "/usr/libexec/openssh/ssh-keysign"), ("su", "/usr/bin/su"), ("sudo", "/usr/bin/sudo"), ("sudoedit", "/usr/bin/sudoedit"),
               ("umount", "/usr/bin/umount"), ("unix_chkpwd", "/usr/sbin/unix_chkpwd"), ("unix_update", "/usr/sbin/unix_update"), ("useradd", "/usr/sbin/useradd"), ("userhelper", "/usr/sbin/userhelper"),
               ("usermod", "/usr/sbin/usermod")]:
    path_exec_rule(f"audit_rules_privileged_commands_{_r}", _p, f"privileged command {_r}")

# ---- immutable, failure mode
@control("audit_rules_immutable", "audit", ANCHOR)
def _immut(ctx):
    pers, loaded = _rules(ctx); found, cites = [], []
    if pers is not None:
        ctrl = [r for r in pers if r.kind == "control" and r.ctrl[0] == "-e"]
        if not ctrl or ctrl[-1].ctrl[1] != "2": return R("fail", "the audit configuration is not made immutable: no '-e 2' rule" if not ctrl else f"the last '-e' rule is -e {ctrl[-1].ctrl[1]}, not -e 2", [S("-e", ctrl[-1].ctrl[1] if ctrl else None, ctrl[-1] if ctrl else None)] if ctrl else [S("-e", None)], [cite_of(ctrl[-1])] if ctrl else [])
        after = [r for r in pers if (r.file, r.line) > (ctrl[-1].file, ctrl[-1].line)]
        if after: return R("fail", f"'-e 2' (line {ctrl[-1].line}) is not the last rule; {len(after)} rule(s) follow it and will not load", [S("-e", "2", ctrl[-1])], [ctrl[-1].cite(), after[0].cite()])
        found.append(S("-e", "2", ctrl[-1])); cites.append(ctrl[-1].cite())
    st = ctx.b.cmd("auditctl-s")
    if st:
        for n, t in st:
            if t.strip().startswith("enabled"):
                en = t.split()[-1]; found.append(S("running enabled", en, file="cmd:auditctl-s", line=n)); cites.append(("cmd:auditctl-s", n))
                if en != "2": return R("fail", f"'-e 2' is configured but the running audit state is enabled {en}", found, cites)
    return R("pass", "'-e 2' is the last audit rule" + (" and the running state is immutable" if st else ""), found, cites)

@control("audit_rules_system_shutdown", "audit", ANCHOR)
def _shutdown(ctx):
    pers, loaded = _rules(ctx)
    if pers is None: raise Insufficient("no persistent audit rules in the input")
    f = [r for r in pers if r.kind == "control" and r.ctrl[0] == "-f"]
    if not f: return R("fail", "no '-f 2' rule: the system does not halt when auditing fails", [S("-f", None)], [])
    ok = f[-1].ctrl[1] == "2"
    return R("pass" if ok else "fail", f"'-f {f[-1].ctrl[1]}'" + (" panics the kernel on audit failure" if ok else ", expected '-f 2'"), [S("-f", f[-1].ctrl[1], f[-1])], [f[-1].cite()])

# ---- judgement items: evidence attached, person decides
@control("audit_rules_privileged_commands", "audit", ANCHOR)
def _priv_all(ctx):
    pers, loaded = _rules(ctx); rs = pers if pers is not None else loaded
    hits = [r for r in rs if r.kind == "syscall" and r.path and "x" in (r.perms or "")]
    return R("review", f"{len(hits)} privileged-command rule(s) are present; whether they cover every setuid and setgid binary on this host needs a filesystem scan (find / -perm /6000) that a file backup cannot show",
             [S("privileged-command rules", len(hits))], [r.cite() for r in hits[:12]])

@control("audit_rules_cron_execution", "audit", ANCHOR)
def _cron(ctx):
    pers, loaded = _rules(ctx); rs = pers if pers is not None else loaded
    hits = [r for r in rs if (r.key and "cron" in r.key.lower()) or (r.path and "cron" in r.path)]
    return R("review", f"{len(hits)} audit rule(s) mention cron; whether scripts and executables run by cron as a privileged user are covered is a person's judgement", [S("cron-related rules", len(hits))], [r.cite() for r in hits[:12]])
