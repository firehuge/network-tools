"""B-64 Linux controls, part 1: sshd, sysctl, login.defs and shell profiles, auditd.conf, SELinux, crypto-policies, fstab, systemd services, banners, core dumps."""
from __future__ import annotations
import re
from .core import control, R, S, num, cite_of, CONTROLS
from .bundle import Insufficient
from . import parse as P

def _fmt(v): return " ".join(v) if isinstance(v, (list, tuple)) else str(v)

# ================================================================ sshd
SSHD_FILE = "/etc/ssh/sshd_config"
_CRYPTO_INC = "/etc/crypto-policies/back-ends/"

def _sshd(ctx):
    doc = ctx.cached("sshd", lambda: P.parse_sshd(ctx.b))
    T = ctx.cached("sshd-T", lambda: P.parse_sshd_T(ctx.b))
    if doc is None and not T: raise Insufficient("sshd_config is not in the input")
    if doc is not None and doc.errors and not T: raise Insufficient(doc.errors[0] + " in " + SSHD_FILE)
    return doc, T

def sshd_value(ctx, kw):
    """(args list, Setting|None, source label, doc). 'sshd -T' (live) first, then the first global sshd_config occurrence (Include and drop-ins resolved), then the OpenSSH default."""
    doc, T = _sshd(ctx)
    if T and kw in T: return T[kw].value, T[kw], "sshd -T", doc
    if doc is not None:
        e = doc.effective(kw)
        if e is not None: return e.value, e, "sshd_config", doc
    d = P.SSHD_DEFAULTS.get(kw)
    return (d.split() if d else None), None, "OpenSSH default", doc

def _sshd_unresolved(doc):
    return [u for u in (doc.unresolved if doc else []) if not u[0].startswith("/etc/crypto-policies/")]

def sshd_rule(rule, kw, test, expect):
    """test(args, ctx) -> bool; expect: text describing the compliant value."""
    @control(rule, "sshd", SSHD_FILE)
    def fn(ctx):
        args, s, src, doc = sshd_value(ctx, kw)
        label = f"{kw}" + (f" ({src})" if src != "sshd_config" else "")
        if args is None: return R("fail", f"{kw} is not set and OpenSSH has no safe default (needs {expect})", [S(kw, None)], [])
        ok = bool(test(args, ctx)); shown = _fmt(args)
        found = [S(kw, shown, s)]
        why = f"{kw} {shown} " + ("(" + src + ")" if src != "sshd_config" else "") + (f" meets {expect}" if ok else f" does not meet {expect}")
        cites = [cite_of(s)] if s is not None else []
        ov = [e for e in (doc.match_overrides(kw) if doc else []) if not test(e.value, ctx)]
        if ok and ov:
            return R("review", why + f"; a Match block sets {kw} {_fmt(ov[0].value)} for {ov[0].scope} (line {ov[0].line}); a conditional override needs a person's decision", found + [S(f"Match {e.scope}", _fmt(e.value), e) for e in ov], cites + [cite_of(e) for e in ov])
        unres = _sshd_unresolved(doc)
        if ok and src == "sshd_config" and unres:
            return R("review", why + f"; Include {unres[0][0]} (line {unres[0][2]}) is not in the input, so an earlier override cannot be ruled out", found, cites + [(unres[0][1], unres[0][2])])
        if not ok and src == "OpenSSH default" and _sshd_unresolved(doc): return R("review", why + "; an Include that is not in the input might set it", found, cites)
        return R("pass" if ok else "fail", why, found, cites)
    return fn

_eq = lambda *vals: (lambda a, c: len(a) >= 1 and a[0].lower() in vals)
def _int_between(lo_name, hi_name, rule, hi_default, lo=1):
    def t(a, c):
        n = num(a[0]) if a else None
        return n is not None and lo <= n <= c.ivar(rule, hi_name, hi_default)
    return t

sshd_rule("sshd_disable_empty_passwords", "permitemptypasswords", _eq("no"), "no")
sshd_rule("sshd_disable_forwarding", "disableforwarding", _eq("yes"), "yes")
sshd_rule("sshd_disable_gssapi_auth", "gssapiauthentication", _eq("no"), "no")
sshd_rule("sshd_disable_kerb_auth", "kerberosauthentication", _eq("no"), "no")
sshd_rule("sshd_disable_rhosts", "ignorerhosts", _eq("yes"), "yes")
sshd_rule("sshd_disable_root_login", "permitrootlogin", _eq("no"), "no")
sshd_rule("sshd_disable_user_known_hosts", "ignoreuserknownhosts", _eq("yes"), "yes")
sshd_rule("sshd_disable_x11_forwarding", "x11forwarding", _eq("no"), "no")
sshd_rule("sshd_do_not_permit_user_env", "permituserenvironment", _eq("no"), "no")
sshd_rule("sshd_enable_pam", "usepam", _eq("yes"), "yes")
sshd_rule("sshd_enable_pubkey_auth", "pubkeyauthentication", _eq("yes"), "yes")
sshd_rule("sshd_enable_strictmodes", "strictmodes", _eq("yes"), "yes")
sshd_rule("sshd_enable_warning_banner", "banner", lambda a, c: bool(a) and a[0] == "/etc/issue", "Banner /etc/issue")
sshd_rule("sshd_enable_warning_banner_net", "banner", lambda a, c: bool(a) and a[0] == "/etc/issue.net", "Banner /etc/issue.net")
sshd_rule("sshd_print_last_log", "printlastlog", _eq("yes"), "yes")
sshd_rule("sshd_set_loglevel_verbose", "loglevel", _eq("verbose"), "VERBOSE")
sshd_rule("sshd_x11_use_localhost", "x11uselocalhost", _eq("yes"), "yes")
sshd_rule("sshd_set_idle_timeout", "clientaliveinterval", lambda a, c: (lambda n: n is not None and 1 <= n <= c.ivar("sshd_set_idle_timeout", "sshd_idle_timeout_value", 600))(num(a[0]) if a else None), "ClientAliveInterval 1 to the profile limit")
sshd_rule("sshd_set_keepalive", "clientalivecountmax", lambda a, c: (lambda n: n is not None and n == c.ivar("sshd_set_keepalive", "var_sshd_set_keepalive", 1))(num(a[0]) if a else None), "ClientAliveCountMax at the profile value")
sshd_rule("sshd_set_login_grace_time", "logingracetime", lambda a, c: (lambda n: n is not None and 1 <= n <= c.ivar("sshd_set_login_grace_time", "sshd_set_login_grace_time", 60))(_secs(a[0]) if a else None), "LoginGraceTime 1 to the profile limit (seconds)")
sshd_rule("sshd_set_max_auth_tries", "maxauthtries", lambda a, c: (lambda n: n is not None and 1 <= n <= c.ivar("sshd_set_max_auth_tries", "sshd_max_auth_tries_value", 4))(num(a[0]) if a else None), "MaxAuthTries at or below the profile limit")
sshd_rule("sshd_set_max_sessions", "maxsessions", lambda a, c: (lambda n: n is not None and 1 <= n <= c.ivar("sshd_set_max_sessions", "sshd_max_sessions", 10))(num(a[0]) if a else None), "MaxSessions at or below the profile limit")

def _secs(v):
    m = re.fullmatch(r"(\d+)([smhdw]?)", str(v).strip().lower())
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)] if m else None

def _maxstartups(a, c):
    p = str(a[0]).split(":") if a else []
    if len(p) != 3 or any(num(x) is None for x in p): return False
    lim = str(c.var("sshd_set_maxstartups", "sshd_set_maxstartups", "10:30:100")).split(":")
    return all(num(x) <= num(y) for x, y in zip(p, lim)) if len(lim) == 3 else False
sshd_rule("sshd_set_maxstartups", "maxstartups", _maxstartups, "MaxStartups start:rate:full at or below the profile triple")

def _size(v):
    m = re.fullmatch(r"(\d+)([kKmMgG]?)", str(v).strip())
    return int(m.group(1)) * {"": 1, "k": 1024, "m": 1 << 20, "g": 1 << 30}[m.group(2).lower()] if m else None
def _rekey(a, c):
    if not a or a[0].lower() == "default" or _size(a[0]) is None: return False
    lim = _size(c.var("sshd_rekey_limit", "var_rekey_limit_size", "1G")); tl = _secs(c.var("sshd_rekey_limit", "var_rekey_limit_time", "1h"))
    if _size(a[0]) > lim: return False
    return len(a) >= 2 and _secs(a[1]) is not None and 0 < _secs(a[1]) <= tl
sshd_rule("sshd_rekey_limit", "rekeylimit", _rekey, "RekeyLimit size and time at or below the profile limits")

@control("sshd_limit_user_access", "sshd", SSHD_FILE)
def _sshd_limit(ctx):
    doc, T = _sshd(ctx); found, cites = [], []
    for kw in ("allowusers", "allowgroups", "denyusers", "denygroups"):
        a, s, src, d = sshd_value(ctx, kw)
        if T and kw in T and T[kw].value and T[kw].value != ["none"]: found.append(S(kw, _fmt(T[kw].value), T[kw])); cites.append(cite_of(T[kw]))
        elif doc is not None:
            for e in (x for x in doc.entries if x.key == kw and x.scope is None): found.append(S(kw, _fmt(e.value), e)); cites.append(cite_of(e))
    if found: return R("pass", "access is limited with " + ", ".join(sorted({f["scope"] for f in found})), found, cites)
    return R("fail", "none of AllowUsers, AllowGroups, DenyUsers or DenyGroups is set, so any account that can authenticate may log in", [S("allowusers/allowgroups/denyusers/denygroups", None)], [])

@control("sshd_include_crypto_policy", "sshd", SSHD_FILE)
def _sshd_crypto(ctx):
    doc, T = _sshd(ctx)
    if doc is None: raise Insufficient("sshd_config is not in the input")
    inc = [e for e in doc.entries if e.key == "include" and e.scope is None and any(a.startswith(_CRYPTO_INC) and "opensshserver" in a for a in e.value)]
    if not inc: return R("fail", "no Include of /etc/crypto-policies/back-ends/opensshserver.config in sshd_config or its drop-ins (the system crypto policy is not applied to sshd)", [S("Include crypto-policy", None)], [])
    overrides = [e for e in doc.entries if e.scope is None and e.key in ("ciphers", "macs", "kexalgorithms", "casignaturealgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "gssapikexalgorithms")
                 and (e.file, e.line) < (inc[0].file, inc[0].line) and e.file == inc[0].file or (e.key in ("ciphers", "macs", "kexalgorithms") and e.scope is None and doc.entries.index(e) < doc.entries.index(inc[0]))]
    if overrides:
        return R("fail", f"{overrides[0].key} is set at line {overrides[0].line} before the crypto-policy Include (first value wins), so the policy is overridden", [S("Include crypto-policy", _fmt(inc[0].value), inc[0])] + [S(e.key, _fmt(e.value), e) for e in overrides], [cite_of(inc[0])] + [cite_of(e) for e in overrides])
    return R("pass", "sshd includes the system crypto policy (" + _fmt(inc[0].value) + ") and no cipher, MAC or key-exchange keyword precedes it", [S("Include crypto-policy", _fmt(inc[0].value), inc[0])], [cite_of(inc[0])])

# ================================================================ sysctl
SYSCTL_ANCHOR = ("/etc/sysctl.conf", "/etc/sysctl.d/", "cmd:sysctl-a")
def _sysctl_present(ctx):
    b = ctx.b
    return bool(P.sysctl_files(b)) or b.cmd("sysctl-a") is not None or b.any_under("/etc/sysctl.d/") or b.any_under("/usr/lib/sysctl.d/") or b.has("/etc/sysctl.conf")

def sysctl_rule(rule, key, ok_values, runtime_only=False, persist=True):
    """ok_values: set of acceptable strings, or a callable(ctx) -> set. A compliant value must be configured AND, when 'sysctl -a' was collected, running."""
    @control(rule, "sysctl")
    def fn(ctx):
        if not _sysctl_present(ctx): raise Insufficient("no sysctl configuration or 'sysctl -a' output in the input")
        want = ok_values(ctx) if callable(ok_values) else ok_values
        want = {str(x) for x in want}
        assign = ctx.cached("sysctl-assign", lambda: P.parse_sysctl_assignments(ctx.b)); run = ctx.cached("sysctl-run", lambda: P.parse_sysctl_runtime(ctx.b))
        cfg = P.sysctl_effective(assign, key); rt = run.get(key) if run else None
        shown_want = "/".join(sorted(want))
        found, cites = [], []
        if cfg: found.append(S(key + " (configured)", cfg.value, cfg)); cites.append(cite_of(cfg))
        if rt: found.append(S(key + " (running)", rt.value, rt)); cites.append(cite_of(rt))
        norm = lambda v: " ".join(str(v).split())
        if runtime_only:
            if rt is None: return R("review", f"{key} is a runtime value; this input has no 'sysctl -a' output, so it cannot be decided from a file backup", found, cites)
            return R("pass" if norm(rt.value) in want else "fail", f"running {key} = {rt.value}" + ("" if norm(rt.value) in want else f", expected {shown_want}"), found, cites)
        if cfg is None:
            if rt is not None and norm(rt.value) in want: return R("fail", f"running {key} = {rt.value} but it is not set in /etc/sysctl.conf or /etc/sysctl.d, so it will not survive a reboot (expected {shown_want} in configuration)", found, cites)
            return R("fail", f"{key} is not set in /etc/sysctl.conf, /etc/sysctl.d or the other sysctl directories" + (f" (running value {rt.value})" if rt else ""), found or [S(key, None)], cites)
        if norm(cfg.value) not in want: return R("fail", f"{key} = {cfg.value} in {cfg.file}, expected {shown_want}", found, cites)
        if rt is not None and norm(rt.value) not in want: return R("fail", f"configured {key} = {cfg.value} but the running value is {rt.value}; reload with sysctl --system", found, cites)
        return R("pass", f"{key} = {cfg.value} in {cfg.file}" + (f" and running" if rt else " (no running value collected)"), found, cites)
    return fn

for _r, _k, _vals in [
    ("sysctl_crypto_fips_enabled", "crypto.fips_enabled", {"1"}), ("sysctl_fs_protected_hardlinks", "fs.protected_hardlinks", {"1"}), ("sysctl_fs_protected_symlinks", "fs.protected_symlinks", {"1"}),
    ("sysctl_kernel_core_pattern", "kernel.core_pattern", {"|/bin/false"}), ("sysctl_kernel_dmesg_restrict", "kernel.dmesg_restrict", {"1"}), ("sysctl_kernel_kexec_load_disabled", "kernel.kexec_load_disabled", {"1"}),
    ("sysctl_kernel_kptr_restrict", "kernel.kptr_restrict", {"1", "2"}), ("sysctl_kernel_perf_event_paranoid", "kernel.perf_event_paranoid", {"2", "3"}),
    ("sysctl_kernel_randomize_va_space", "kernel.randomize_va_space", {"2"}), ("sysctl_kernel_unprivileged_bpf_disabled", "kernel.unprivileged_bpf_disabled", {"1", "2"}),
    ("sysctl_kernel_yama_ptrace_scope", "kernel.yama.ptrace_scope", {"1", "2", "3"}), ("sysctl_net_core_bpf_jit_harden", "net.core.bpf_jit_harden", {"2"}),
    ("sysctl_user_max_user_namespaces_no_remediation", "user.max_user_namespaces", {"0"}), ("sysctl_net_ipv4_ip_forward", "net.ipv4.ip_forward", {"0"}),
    ("sysctl_net_ipv4_conf_all_send_redirects", "net.ipv4.conf.all.send_redirects", {"0"}), ("sysctl_net_ipv4_conf_default_send_redirects", "net.ipv4.conf.default.send_redirects", {"0"}),
    ("sysctl_net_ipv4_conf_all_forwarding", "net.ipv4.conf.all.forwarding", {"0"}), ("sysctl_net_ipv6_conf_all_forwarding", "net.ipv6.conf.all.forwarding", {"0"})]:
    sysctl_rule(_r, _k, _vals, runtime_only=(_r == "sysctl_crypto_fips_enabled"))
_NET = ["net_ipv4_conf_all_accept_redirects", "net_ipv4_conf_all_accept_source_route", "net_ipv4_conf_all_log_martians", "net_ipv4_conf_all_rp_filter", "net_ipv4_conf_all_secure_redirects",
        "net_ipv4_conf_default_accept_redirects", "net_ipv4_conf_default_accept_source_route", "net_ipv4_conf_default_log_martians", "net_ipv4_conf_default_rp_filter",
        "net_ipv4_conf_default_secure_redirects", "net_ipv4_icmp_echo_ignore_broadcasts", "net_ipv4_icmp_ignore_bogus_error_responses", "net_ipv4_tcp_syncookies",
        "net_ipv6_conf_all_accept_ra", "net_ipv6_conf_all_accept_redirects", "net_ipv6_conf_all_accept_source_route", "net_ipv6_conf_default_accept_ra",
        "net_ipv6_conf_default_accept_redirects", "net_ipv6_conf_default_accept_source_route"]
_FLAT = {"net_ipv4_icmp_echo_ignore_broadcasts": "net.ipv4.icmp_echo_ignore_broadcasts", "net_ipv4_icmp_ignore_bogus_error_responses": "net.ipv4.icmp_ignore_bogus_error_responses",
         "net_ipv4_tcp_syncookies": "net.ipv4.tcp_syncookies"}
for _r in _NET:
    _dflt = "1" if re.search(r"log_martians|rp_filter|icmp|syncookies", _r) else "0"
    _key = _FLAT.get(_r)
    if _key is None:
        _m = re.match(r"^net_(ipv[46])_conf_(all|default)_(.+)$", _r); _key = f"net.{_m.group(1)}.conf.{_m.group(2)}.{_m.group(3)}"
    sysctl_rule("sysctl_" + _r, _key, (lambda rr, dd: (lambda ctx: {ctx.var("sysctl_" + rr, f"sysctl_{rr}_value", dd)}))(_r, _dflt))
