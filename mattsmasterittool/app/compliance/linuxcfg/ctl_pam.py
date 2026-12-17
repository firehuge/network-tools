"""B-64 Linux controls, part 3: PAM stacks (system-auth, password-auth, su), pwquality, faillock, pwhistory, pam_unix, authselect."""
from __future__ import annotations
import re
from .core import control, R, S, num, cite_of
from .bundle import Insufficient
from . import parse as P

FILES = ("/etc/pam.d/system-auth", "/etc/pam.d/password-auth")
ANCHOR = FILES            # either file is enough to start; a rule that needs both reports the missing one as a fail with the path

def _pam(ctx, f): return ctx.cached("pam:" + f, lambda: P.parse_pam_file(ctx.b, f))
def _kv(ctx, f): return ctx.cached("kv:" + f, lambda: P.parse_kv(ctx.b, f))
def _pwq_conf(ctx): return ctx.cached("pwq", lambda: P.pwquality_settings(ctx.b))[0]

PWQ_DEFAULTS = {"minlen": "8", "dcredit": "0", "ucredit": "0", "lcredit": "0", "ocredit": "0", "minclass": "0", "maxrepeat": "0", "maxclassrepeat": "0", "difok": "1", "dictcheck": "1",
                "retry": "3", "maxsequence": "0", "enforce_for_root": None}
FL_DEFAULTS = {"deny": "3", "fail_interval": "900", "unlock_time": "600", "dir": "/var/run/faillock"}

def per_file(ctx, fn):
    """Run fn(path, pam_lines) on system-auth and password-auth: [(path, result-dict)] where each result is (ok|None, text, found, cites). Missing file -> fail line."""
    out = []
    for f in FILES:
        ls = _pam(ctx, f)
        out.append((f, ls))
    return out

def combine(results, ok_text):
    """results: [(path, ok(True/False/None), text, found, cites)] -> R. Any fail -> fail; any None -> review; else pass."""
    found = [x for r in results for x in r[3]]; cites = [c for r in results for c in r[4]]
    bad = [r for r in results if r[1] is False]; rev = [r for r in results if r[1] is None]
    if bad: return R("fail", "; ".join(f"{r[0].rsplit('/', 1)[-1]}: {r[2]}" for r in bad), found, cites)
    if rev: return R("review", "; ".join(f"{r[0].rsplit('/', 1)[-1]}: {r[2]}" for r in rev), found, cites)
    return R("pass", ok_text + " (" + ", ".join(r[0].rsplit('/', 1)[-1] for r in results) + ")", found, cites)

def need_stack(ctx):
    if not any(_pam(ctx, f) for f in FILES): raise Insufficient("neither /etc/pam.d/system-auth nor /etc/pam.d/password-auth is in the input")

# ---------------------------------------------------------------- pwquality
def pwq_rule(rule, name, test, expect, var=None, vdef=None, flag=False):
    @control(rule, "pam", ANCHOR)
    def fn(ctx):
        need_stack(ctx); lim = ctx.var(rule, var, vdef) if var else None; res = []
        conf = _pwq_conf(ctx); ex_ = expect(lim) if callable(expect) else expect
        for f in FILES:
            ls = _pam(ctx, f)
            if ls is None: res.append((f, False, f"{f} is not in the input", [], [])); continue
            lines = [l for l in ls if l.type == "password" and l.module == "pam_pwquality.so"]
            if not lines: res.append((f, False, "no 'password ... pam_pwquality.so' line, so password quality is not enforced", [S("pam_pwquality", None)], [])); continue
            pl = lines[0]; a = pl.arg(name)
            if a is not None and a is not True: val, src, setting = a, "module argument", None
            elif a is True: val, src, setting = True, "module argument", None
            elif name in conf: val, src, setting = conf[name].value, "pwquality.conf", conf[name]
            else: val, src, setting = PWQ_DEFAULTS.get(name), "libpwquality default", None
            found = [S(f"{name} ({f.rsplit('/', 1)[-1]}, {src})", val if val is not None else "not set", setting, file=None if setting else pl.file, line=None if setting else pl.line)]
            cites = [pl.cite()] + ([cite_of(setting)] if setting else [])
            if flag: ok = val not in (None, False, "0") if name != "enforce_for_root" else (val is True or val is not None)
            else: ok = test(val, lim) if val is not None else False
            res.append((f, ok, f"{name} {val}" + (f" in {src}" if src else "") + ("" if ok else f" does not meet {ex_}"), found, cites))
        return combine(res, f"{name} meets {ex_}")
    return fn

pwq_rule("accounts_password_pam_minlen", "minlen", lambda v, l: num(v) is not None and num(v) >= num(l), lambda l: f"minlen at least {l}", "var_password_pam_minlen", 15)
for _n, _r in [("dcredit", "accounts_password_pam_dcredit"), ("ucredit", "accounts_password_pam_ucredit"), ("lcredit", "accounts_password_pam_lcredit"), ("ocredit", "accounts_password_pam_ocredit")]:
    pwq_rule(_r, _n, lambda v, l: num(v) is not None and num(v) <= num(l), (lambda n: lambda l: f"{n} at most {l} (at least one character of the class)")(_n), "var_password_pam_" + _n, -1)
pwq_rule("accounts_password_pam_difok", "difok", lambda v, l: num(v) is not None and num(v) >= num(l), lambda l: f"difok at least {l}", "var_password_pam_difok", 8)
pwq_rule("accounts_password_pam_maxrepeat", "maxrepeat", lambda v, l: num(v) is not None and 0 < num(v) <= num(l), lambda l: f"maxrepeat 1 to {l}", "var_password_pam_maxrepeat", 3)
pwq_rule("accounts_password_pam_maxclassrepeat", "maxclassrepeat", lambda v, l: num(v) is not None and 0 < num(v) <= num(l), lambda l: f"maxclassrepeat 1 to {l}", "var_password_pam_maxclassrepeat", 4)
pwq_rule("accounts_password_pam_maxsequence", "maxsequence", lambda v, l: num(v) is not None and 0 < num(v) <= num(l), lambda l: f"maxsequence 1 to {l}", "var_password_pam_maxsequence", 3)
pwq_rule("accounts_password_pam_minclass", "minclass", lambda v, l: num(v) is not None and num(v) >= num(l), lambda l: f"minclass at least {l}", "var_password_pam_minclass", 4)
pwq_rule("accounts_password_pam_dictcheck", "dictcheck", lambda v, l: num(v) is not None and num(v) != 0, "dictcheck not 0 (dictionary check on)")
pwq_rule("accounts_password_pam_pwquality_retry", "retry", lambda v, l: num(v) is not None and 1 <= num(v) <= num(l), lambda l: f"retry 1 to {l}", "var_password_pam_retry", 3)
pwq_rule("accounts_password_pam_enforce_root", "enforce_for_root", lambda v, l: True, "enforce_for_root set", flag=True)

def pwq_present(rule, path):
    @control(rule, "pam", path)
    def fn(ctx):
        ls = _pam(ctx, path); lines = [l for l in ls if l.type == "password" and l.module == "pam_pwquality.so"]
        if not lines: return R("fail", f"{path} has no 'password ... pam_pwquality.so' line", [S("pam_pwquality", None)], [])
        pl = lines[0]; ok = pl.control in ("requisite", "required") or pl.control.startswith("[")
        return R("pass" if ok else "fail", f"pam_pwquality.so is {pl.control} in the password stack of {path.rsplit('/', 1)[-1]}" + ("" if ok else "; it must be requisite or required"), [S("pam_pwquality", pl.control, file=pl.file, line=pl.line)], [pl.cite()])
pwq_present("accounts_password_pam_pwquality_system_auth", "/etc/pam.d/system-auth"); pwq_present("accounts_password_pam_pwquality_password_auth", "/etc/pam.d/password-auth")

# ---------------------------------------------------------------- pwhistory / pam_unix
def _hist(ctx, pl):
    hv = pl.arg("remember"); conf = {s.key: s for s in (_kv(ctx, "/etc/security/pwhistory.conf") or [])}
    if hv is not None and hv is not True: return hv, None, "module argument"
    if "remember" in conf: return conf["remember"].value, conf["remember"], "pwhistory.conf"
    return None, None, ""

def pwhistory_rule(rule, path):
    @control(rule, "pam", path)
    def fn(ctx):
        lim = ctx.ivar(rule, "var_password_pam_remember", 24 if ctx.profile != "stig" else 5)
        flags = [x.strip() for x in str(ctx.var(rule, "var_password_pam_remember_control_flag", "requisite")).replace("|", ",").split(",") if x.strip()]
        ls = _pam(ctx, path); lines = [l for l in ls if l.type == "password" and l.module == "pam_pwhistory.so"]
        if not lines: return R("fail", f"{path} has no 'password ... pam_pwhistory.so' line (password reuse is not limited)", [S("pam_pwhistory", None)], [])
        pl = lines[0]; v, st, src = _hist(ctx, pl); n = num(v)
        found = [S("remember", v, st, file=pl.file if not st else None, line=pl.line if not st else None)]; cites = [pl.cite()] + ([cite_of(st)] if st else [])
        if n is None: return R("fail", "pam_pwhistory has no remember= argument and pwhistory.conf sets none", found, cites)
        ok = n >= lim and (pl.control in flags or not flags)
        return R("pass" if ok else "fail", f"pam_pwhistory remember={n} ({src}), control {pl.control}" + ("" if ok else f"; expected remember at least {lim} with control {'/'.join(flags)}"), found, cites)
pwhistory_rule("accounts_password_pam_pwhistory_remember_system_auth", "/etc/pam.d/system-auth"); pwhistory_rule("accounts_password_pam_pwhistory_remember_password_auth", "/etc/pam.d/password-auth")

@control("accounts_password_pam_pwhistory_enforce_for_root", "pam", ANCHOR)
def _hist_root(ctx):
    need_stack(ctx); res = []; conf = {s.key: s for s in (_kv(ctx, "/etc/security/pwhistory.conf") or [])}
    for f in FILES:
        ls = _pam(ctx, f) or []; lines = [l for l in ls if l.type == "password" and l.module == "pam_pwhistory.so"]
        if not lines: res.append((f, False, "no pam_pwhistory.so line", [], [])); continue
        pl = lines[0]; ok = pl.has("enforce_for_root") or "enforce_for_root" in conf
        res.append((f, ok, "enforce_for_root " + ("set" if ok else "is not set"), [S("enforce_for_root", ok, file=pl.file, line=pl.line)], [pl.cite()]))
    return combine(res, "pam_pwhistory enforce_for_root is set")

def unix_rule(rule, test, expect, what):
    @control(rule, "pam", ANCHOR)
    def fn(ctx):
        need_stack(ctx); res = []
        for f in FILES:
            ls = _pam(ctx, f)
            if ls is None: res.append((f, False, f"{f} is not in the input", [], [])); continue
            lines = [l for l in ls if l.type == "password" and l.module == "pam_unix.so"]
            if not lines: res.append((f, False, "no 'password ... pam_unix.so' line", [S("pam_unix", None)], [])); continue
            pl = lines[0]; ok, val = test(pl, ctx)
            res.append((f, ok, what + " " + str(val) + ("" if ok else f" does not meet {expect(ctx) if callable(expect) else expect}"), [S(what, val, file=pl.file, line=pl.line)], [pl.cite()]))
        return combine(res, f"{what} meets {expect(ctx) if callable(expect) else expect}")
    return fn
unix_rule("accounts_password_pam_unix_rounds_system_auth", lambda pl, ctx: (lambda n: (n is not None and n >= ctx.ivar("accounts_password_pam_unix_rounds_system_auth", "var_password_pam_unix_rounds", 100000), n if n is not None else "not set"))(num(pl.arg("rounds"))), "rounds at or above the profile value", "rounds")
unix_rule("accounts_password_pam_unix_rounds_password_auth", lambda pl, ctx: (lambda n: (n is not None and n >= ctx.ivar("accounts_password_pam_unix_rounds_password_auth", "var_password_pam_unix_rounds", 100000), n if n is not None else "not set"))(num(pl.arg("rounds"))), "rounds at or above the profile value", "rounds")
unix_rule("accounts_password_pam_unix_no_remember", lambda pl, ctx: (not pl.has("remember"), pl.arg("remember") if pl.has("remember") else "absent"), "no remember= on pam_unix (pam_pwhistory keeps the history)", "pam_unix remember")
unix_rule("set_password_hashing_algorithm_systemauth", lambda pl, ctx: (pl.has(str(ctx.var("set_password_hashing_algorithm_systemauth", "var_password_hashing_algorithm_pam", "sha512"))), "sha512" if pl.has("sha512") else ("yescrypt" if pl.has("yescrypt") else "not set")), "the profile hashing algorithm", "hash")
unix_rule("set_password_hashing_algorithm_passwordauth", lambda pl, ctx: (pl.has(str(ctx.var("set_password_hashing_algorithm_passwordauth", "var_password_hashing_algorithm_pam", "sha512"))), "sha512" if pl.has("sha512") else ("yescrypt" if pl.has("yescrypt") else "not set")), "the profile hashing algorithm", "hash")

@control("no_empty_passwords", "pam", ANCHOR)
def _nullok(ctx):
    need_stack(ctx); found, cites, bad = [], [], []
    for f in FILES:
        for pl in _pam(ctx, f) or []:
            if pl.module == "pam_unix.so" and pl.has("nullok"): bad.append(pl); found.append(S("nullok", f.rsplit("/", 1)[-1], file=pl.file, line=pl.line)); cites.append(pl.cite())
    if bad: return R("fail", f"pam_unix.so has nullok ({len(bad)} line(s)), so an account with an empty password can log in", found, cites)
    return R("pass", "no pam_unix.so line in system-auth or password-auth uses nullok", [S("nullok", "absent")], [])

@control("set_password_hashing_algorithm_libuserconf", "pam", "/etc/libuser.conf")
def _libuser(ctx):
    want = str(ctx.var("set_password_hashing_algorithm_libuserconf", "var_password_hashing_algorithm_pam", "sha512")).lower(); hit = None
    for n, t in ctx.b.lines("/etc/libuser.conf") or []:
        m = re.match(r"^\s*crypt_style\s*=\s*(\S+)", t)
        if m: hit = (n, m.group(1))
    real = ctx.b.file_of("/etc/libuser.conf")
    if hit is None: return R("fail", "crypt_style is not set in /etc/libuser.conf", [S("crypt_style", None)], [])
    ok = hit[1].lower() == want
    return R("pass" if ok else "fail", f"crypt_style = {hit[1]}" + ("" if ok else f", expected {want}"), [S("crypt_style", hit[1], file=real, line=hit[0])], [(real, hit[0])])

# ---------------------------------------------------------------- faillock
def fl_eff(ctx, pl_list, name):
    """module argument of any pam_faillock line, else faillock.conf, else the default: (value, Setting|None, cite, source)."""
    for pl in pl_list:
        a = pl.arg(name)
        if a is not None: return a, None, pl.cite(), "module argument"
    conf = {s.key: s for s in (_kv(ctx, "/etc/security/faillock.conf") or [])}
    if name in conf: return conf[name].value, conf[name], cite_of(conf[name]), "faillock.conf"
    return FL_DEFAULTS.get(name), None, None, "default"

def faillock_rule(rule, name, test, expect):
    @control(rule, "pam", ANCHOR)
    def fn(ctx):
        need_stack(ctx); res = []; ex_ = expect(ctx) if callable(expect) else expect
        for f in FILES:
            ls = _pam(ctx, f)
            if ls is None: res.append((f, False, f"{f} is not in the input", [], [])); continue
            fl = [l for l in ls if l.module == "pam_faillock.so"]
            if not any(l.type == "auth" for l in fl): res.append((f, False, "pam_faillock.so is not in the auth stack, so failed logins are not counted", [S("pam_faillock", None)], [])); continue
            v, st, c, src = fl_eff(ctx, fl, name)
            found = [S(f"{name} ({f.rsplit('/', 1)[-1]}, {src})", v if v is not None else "not set", st, file=None if st else fl[0].file, line=None if st else fl[0].line)]
            cites = [fl[0].cite()] + ([c] if c else [])
            ok = test(v, ctx) if v is not None else False
            res.append((f, ok, f"{name} {v if v is not None else 'not set'} ({src})" + ("" if ok else f" does not meet {ex_}"), found, cites))
        return combine(res, f"{name} meets {ex_}")
    return fn
def _unlock_ok(v, ctx):
    n = num(v); lim = ctx.ivar("accounts_passwords_pam_faillock_unlock_time", "accounts_passwords_pam_faillock_unlock_time", 0)
    if n is None: return False
    return n == 0 if ctx.profile == "stig" else (n == 0 or n >= lim)
faillock_rule("accounts_passwords_pam_faillock_deny", "deny", lambda v, c: num(v) is not None and 0 < num(v) <= c.ivar("accounts_passwords_pam_faillock_deny", "accounts_passwords_pam_faillock_deny", 3), lambda c: f"deny 1 to {c.ivar('accounts_passwords_pam_faillock_deny', 'accounts_passwords_pam_faillock_deny', 3)}")
faillock_rule("accounts_passwords_pam_faillock_unlock_time", "unlock_time", _unlock_ok, lambda c: "unlock_time 0 (manual unlock)" if c.profile == "stig" else "unlock_time 0 or at least the profile value")
faillock_rule("accounts_passwords_pam_faillock_interval", "fail_interval", lambda v, c: num(v) is not None and num(v) >= c.ivar("accounts_passwords_pam_faillock_interval", "accounts_passwords_pam_faillock_fail_interval", 900), "fail_interval at least the profile value")
faillock_rule("accounts_passwords_pam_faillock_deny_root", "even_deny_root", lambda v, c: v not in (None, "0", False), "even_deny_root set")
faillock_rule("accounts_passwords_pam_faillock_audit", "audit", lambda v, c: v not in (None, "0", False), "audit set")
faillock_rule("accounts_passwords_pam_faillock_dir", "dir", lambda v, c: str(v).startswith("/var/log/faillock"), "dir under /var/log/faillock")

@control("accounts_passwords_pam_faillock_even_deny_root_or_root_unlock_time", "pam", ANCHOR)
def _fl_root(ctx):
    need_stack(ctx); res = []; lim = ctx.ivar("accounts_passwords_pam_faillock_even_deny_root_or_root_unlock_time", "accounts_passwords_pam_faillock_root_unlock_time", 60)
    for f in FILES:
        ls = _pam(ctx, f) or []; fl = [l for l in ls if l.module == "pam_faillock.so"]
        if not any(l.type == "auth" for l in fl): res.append((f, False, "pam_faillock.so is not in the auth stack", [], [])); continue
        ed, st1, c1, s1 = fl_eff(ctx, fl, "even_deny_root"); ru, st2, c2, s2 = fl_eff(ctx, fl, "root_unlock_time")
        ok = ed not in (None, False, "0") or (num(ru) is not None and (num(ru) == 0 or num(ru) >= lim))
        res.append((f, ok, f"even_deny_root {ed or 'not set'}, root_unlock_time {ru or 'not set'}" + ("" if ok else "; root can be locked out for neither"), [S("even_deny_root", ed, st1), S("root_unlock_time", ru, st2)], [fl[0].cite()] + [c for c in (c1, c2) if c]))
    return combine(res, "root accounts are subject to lockout")

# ---------------------------------------------------------------- authselect / su
@control("enable_authselect", "pam", None)
def _authselect(ctx):
    ls = ctx.b.lines("/etc/authselect/authselect.conf")
    if ls is None: return R("fail", "no /etc/authselect/authselect.conf: no authselect profile is selected, so PAM files are hand-edited", [S("authselect profile", None)], [])
    prof = ls[0][1].strip() if ls else ""
    return R("pass" if prof else "fail", f"authselect profile {prof or '(empty)'} is selected", [S("authselect profile", prof, file=ctx.b.file_of("/etc/authselect/authselect.conf"), line=ls[0][0])], [(ctx.b.file_of("/etc/authselect/authselect.conf"), ls[0][0])])

def su_rule(rule, group):
    @control(rule, "pam", "/etc/pam.d/su")
    def fn(ctx):
        ls = _pam(ctx, "/etc/pam.d/su"); lines = [l for l in ls if l.type == "auth" and l.module == "pam_wheel.so" and l.control in ("required", "requisite")]
        want = str(ctx.var(rule, "var_pam_wheel_group_for_su", "sugroup")) if group else None
        if not lines: return R("fail", "/etc/pam.d/su has no active 'auth required pam_wheel.so' line, so any user can try su", [S("pam_wheel", None)], [])
        pl = lines[0]; ok = pl.has("use_uid") and (not group or pl.arg("group") == want)
        return R("pass" if ok else "fail", f"pam_wheel.so {' '.join(pl.args)}" + ("" if ok else f"; expected use_uid" + (f" and group={want}" if group else "")), [S("pam_wheel", " ".join(pl.args), file=pl.file, line=pl.line)], [pl.cite()])
su_rule("use_pam_wheel_for_su", False); su_rule("use_pam_wheel_group_for_su", True)
