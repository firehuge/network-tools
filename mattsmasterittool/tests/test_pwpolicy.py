"""B-06 password and MFA alignment: lookup order (setting, profile parameter, default), bounds, set/change/reset enforcement, history, blocklist, expiry and forced change at
sign-in, break-glass and last-admin exemptions, profile-required MFA, lockout fallback, preview warning, RBAC and CSRF, first-run MFA default. Script style, own temp DB, synthetic data only."""
import os, sys, tempfile, re, hashlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, checkpw, q, now
from app import security as sec, pwhash, authguard as ag
from app.p4 import profiles as pf, pwpolicy as pp, mfa
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def setting(k): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v")
def setset(k, v):
    if v is None: ex("DELETE FROM settings WHERE k=?", (k,))
    else: ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    ag.flush_cache()
def urow(un): return q("SELECT * FROM users WHERE username=?", (un,), one=True)
def audited(like): return bool(q("SELECT 1 FROM audit WHERE action LIKE ?", (like,), one=True))
_act = pf.active
def assign(pid):   # pretend a platform assignment (the real apply path is covered by test_profiles)
    pf.active = (lambda k, s: {"profile_id": pid} if (k == "platform" and pid) else _act(k, s))
    pp._LK["t"] = 0

# ---- registry: bounds and availability
pr, reg = pf.params_registry(), pf.registry()
for k in ("acct_pw_min_length", "acct_pw_min_length_mfa", "acct_pw_history", "acct_pw_max_age_days"): assert "min" in pr[k] and "max" in pr[k], k
assert pf.load()[1] == [] and pr["lockout_attempts"]["min"] == 3 and pr["lockout_seconds"]["max"] == 86400
assert all(reg[k]["available"] and "requires" not in reg[k] for k in ("pw_min_length", "pw_min_length_mfa", "pw_composition", "pw_history", "pw_max_age_days", "pw_blocklist"))
assert pf.check_value(pr["acct_pw_min_length"], 7) and not pf.check_value(pr["acct_pw_min_length"], 8) and pf.check_value(pr["acct_pw_history"], 25) and pf.check_value(reg["pw_min_length"], 129)
ok("params registered with min and max, pw_* settings now available, profile files validate")

with TestClient(app) as plat, TestClient(app) as tadm, TestClient(app) as usr:
    for un, g, pa in (("padm", "Admin", 1), ("padm2", "Admin", 1), ("tadm", "Helpdesk", 0), ("bob", "Server", 0), ("bg1", "Server", 0), ("old1", "Server", 0), ("short1", "Server", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    o = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tadm", o, "tenant_admin"))

    # ---- defaults keep today's rules; lookup order setting > profile param > default
    pol = pp.policy(); assert pol["length"] == (12, "default") and pol["composition"] == ("letter_digit", "default") and pol["mfa"] == ("none", "default")
    assert sec.validate_new_password("short1") and sec.validate_new_password("abcdefghijklmnop") and sec.validate_new_password("a-long-enough-pass1") is None
    assert "Password required" == sec.validate_new_password("") and "commonly used" in sec.validate_new_password("Password1234"); ok("defaults equal the old rules (12, letter and digit); the shipped blocklist rejects common passwords")
    assign("identity-63b4"); pol = pp.policy()
    assert pol["length"] == (15, "profile:identity-63b4") and pol["length_mfa"][0] == 8 and pol["composition"][0] == "none" and pol["mfa"][0] == "admins"
    assert sec.validate_new_password("fourteen-chars") and sec.validate_new_password("fifteen-chars-ok") is None and sec.validate_new_password("only letters here ok") is None; ok("a profile parameter drives length and drops composition")
    setset("pw_min_length", "20"); pol = pp.policy(); assert pol["length"] == (20, "setting") and sec.validate_new_password("fifteen-chars-ok"); ok("an explicit setting wins over the profile parameter")
    setset("pw_min_length", None)
    assert pp._stricter("length", (15, "a"), (12, "b"))[0] == 15 and pp._stricter("max_age", (0, "a"), (90, "b"))[0] == 90 and pp._stricter("max_age", (60, "a"), (90, "b"))[0] == 60 and pp._stricter("mfa", ("none", "a"), ("all", "b"))[0] == "all"; ok("an organization can only tighten (strictest wins)")
    bob = urow("bob"); ex("UPDATE users SET totp_enabled=1, totp_secret='JBSWY3DPEHPK3PXP' WHERE username='bob'")
    assert pp.min_length(pp.policy_for(urow("bob")), True) == 8 and sec.validate_new_password("eight-ch", "bob", urow("bob")) is None and sec.validate_new_password("eight-ch", "bob", bob); ok("with MFA the 63B-4 minimum of 8 applies (without MFA 15)")
    ex("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE username='bob'"); assign(None)

    # ---- long passwords (B-20 hashing) and username-based passwords
    os.environ["MMIT_PASSWORD_HASH"] = "pbkdf2"; pwhash._T["t"] = 0
    assert sec.validate_new_password("x1" * 60) is None and "too long" in sec.validate_new_password("x1" * 600); os.environ.pop("MMIT_PASSWORD_HASH"); pwhash._T["t"] = 0
    assert sec.validate_new_password("padm-padm1", "padm") and sec.validate_new_password("padm-has-a-long-tail-9", "padm") is None; ok("long passwords accepted up to the hash limit; passwords built from the username refused")

    # ---- history, set, reset
    uid = urow("bob")["id"]; setset("pw_history", "2")
    for p in ("First-pass-1234", "Second-pass-1234", "Third-pass-1234"): pp.set_password(uid, p)
    assert urow("bob")["pw_changed_ts"] and q("SELECT COUNT(*) n FROM pw_history WHERE user_id=?", (uid,), one=True)["n"] == 3
    assert pp.check_history(uid, "Third-pass-1234") and pp.check_history(uid, "Second-pass-1234") and pp.check_history(uid, "First-pass-1234") is not None
    pp.set_password(uid, "Fourth-pass-1234"); assert pp.check_history(uid, "First-pass-1234") is None and pp.check_history(uid, "Second-pass-1234"); ok("history remembers the last N and the current password; older ones may return")
    setset("pw_history", None); assert pp.check_history(uid, "Fourth-pass-1234") and pp.check_history(uid, "First-pass-1234") is None; ok("with history off only the current password is refused")
    tok = "resettoken-" + "a" * 20; ex("INSERT INTO pw_reset_tokens(token_hash,user_id,exp,used,created_by,ts) VALUES(?,?,?,0,'t',?)", (hashlib.sha256(tok.encode()).hexdigest(), uid, "2099-01-01 00:00:00", now()))
    r = usr.get("/login"); csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text); hdr = {"x-csrf-token": csrf.group(1)} if csrf else {}
    for bad in ("short1", "Fourth-pass-1234"):
        usr.post("/reset/" + tok, data={"password": bad, "confirm": bad, "csrf_token": csrf.group(1)}, headers=hdr, follow_redirects=False); assert checkpw("Fourth-pass-1234", urow("bob")["pw_hash"])
    r = usr.post("/reset/" + tok, data={"password": "Fifth-pass-12345", "confirm": "Fifth-pass-12345", "csrf_token": csrf.group(1)}, headers=hdr, follow_redirects=False)
    assert r.status_code == 303 and checkpw("Fifth-pass-12345", urow("bob")["pw_hash"]); ok("reset link enforces length, composition and reuse, then sets the password")

    # ---- sign-in: forced change, expiry, exemptions
    ex("UPDATE users SET pw_hash=? WHERE username IN ('short1','bg1','old1')", (hashpw("Short-pw-99"),))
    assert pp.on_login(urow("short1"), "Short-pw-99") is None; ok("rules still at the built-in default never force a change at sign-in")
    setset("pw_min_length", "14"); ex("UPDATE users SET break_glass=1 WHERE username='bg1'")
    why = pp.on_login(urow("short1"), "Short-pw-99"); assert why and urow("short1")["must_change_pw"] == 1 and audited("password policy: change forced at sign-in%"); ok("a password that fails an explicit rule forces a change at the next request")
    assert pp.on_login(urow("bg1"), "Short-pw-99") is None and not urow("bg1")["must_change_pw"] and audited("password policy: bg1 is exempt (break-glass)%"); ok("a break-glass account is warned about in the audit log, never forced")
    setset("pw_min_length", None); setset("pw_max_age_days", "90")
    ex("UPDATE users SET pw_changed_ts=? WHERE username='old1'", ((dt.datetime.now() - dt.timedelta(days=120)).isoformat(sep=" ")[:19],))
    assert pp.on_login(urow("old1"), "Short-pw-99") and urow("old1")["must_change_pw"] == 1
    assert pp.on_login(urow("bob"), "Fifth-pass-12345") is None and urow("bob")["pw_changed_ts"]
    ex("UPDATE users SET pw_changed_ts=NULL WHERE username='padm2'"); assert pp.on_login(urow("padm2"), PW) is None and urow("padm2")["pw_changed_ts"]; ok("expiry forces a change; an account with no change date starts its clock at sign-in")
    ex("UPDATE users SET pw_changed_ts=? WHERE username='padm'", ("2020-01-01 00:00:00",)); ex("UPDATE users SET active=0 WHERE username='padm2'")
    assert pp.is_last_admin(urow("padm")) and pp.on_login(urow("padm"), PW) is None and not urow("padm")["must_change_pw"]; ex("UPDATE users SET active=1 WHERE username='padm2'")
    assert not pp.is_last_admin(urow("padm")) and pp.on_login(urow("padm"), PW) and urow("padm")["must_change_pw"] == 1; ex("UPDATE users SET must_change_pw=0 WHERE username='padm'"); setset("pw_max_age_days", None)
    ok("the last active administrator is exempt from expiry; with a second administrator the rule applies")

    # ---- HTTP: sign-in with a failing password, forced change page, CSRF, RBAC
    def ack(cl, nxt):
        for path in ("/banner", "/banner/after"):
            m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=" + nxt).text)
            if m: cl.post(path + "/ack", data={"agree": "1", "next": nxt, "csrf_token": m.group(1)})
    def tk(cl, path):
        for _ in range(3):
            m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get(path).text)
            if m: return m.group(1)
            ack(cl, path)
        raise AssertionError("no csrf token " + path)
    def post(cl, url, data=None, page="/settings/password-policy", **kw):
        t = tk(cl, page); return cl.post(url, data=dict(data or {}, csrf_token=t), headers={"x-csrf-token": t}, follow_redirects=False, **kw)
    def login(cl, un, pw=PW):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text); return cl.post("/login", data={"username": un, "password": pw, "csrf_token": m.group(1)}, follow_redirects=False)
    mfa_orig = mfa.user_needs_mfa_enroll; mfa.user_needs_mfa_enroll = lambda u: False
    setset("pw_min_length", "20"); ex("UPDATE users SET must_change_pw=0 WHERE username='short1'")
    with TestClient(app) as sc:
        r = login(sc, "short1", "Short-pw-99"); assert r.status_code == 303 and urow("short1")["must_change_pw"] == 1
        ack(sc, "/me/password"); r = sc.get("/", follow_redirects=False); assert r.status_code in (302, 303) and "/me/password" in r.headers["location"]; ok("sign-in succeeds and the next request goes to the forced password change")
        t = tk(sc, "/me/password"); h = {"x-csrf-token": t}
        r = sc.post("/me/password", data={"password": "Short-pw-99a", "confirm": "Short-pw-99a", "csrf_token": t}, headers=h, follow_redirects=False); assert "20" in r.headers["location"] and urow("short1")["must_change_pw"] == 1
        r = sc.post("/me/password", data={"password": "A-new-very-long-password-1", "confirm": "A-new-very-long-password-1", "csrf_token": t}, headers=h, follow_redirects=False)
        assert r.status_code == 303 and urow("short1")["must_change_pw"] == 0 and urow("short1")["pw_changed_ts"] and audited("changed own password"); ok("the change page enforces the policy and clears the forced change")
    setset("pw_min_length", None)
    login(plat, "padm"); login(tadm, "tadm")
    assert plat.get("/settings/password-policy").status_code in (200, 302); ack(plat, "/settings/password-policy")
    r = plat.get("/settings/password-policy"); assert r.status_code == 200 and "Break-glass" in r.text and "Minimum length" in r.text
    ack(tadm, "/settings/password-policy"); assert tadm.get("/settings/password-policy").status_code == 403
    assert post(tadm, "/settings/password-policy", {"pw_min_length": "9"}, page="/me/password").status_code == 403 and setting("pw_min_length") is None; ok("page and saves are platform administrator only")
    r = plat.post("/settings/password-policy", data={"pw_min_length": "9"}, follow_redirects=False); assert r.status_code == 403 and setting("pw_min_length") is None; ok("a save without the CSRF token is refused")
    r = post(plat, "/settings/password-policy", dict(pw_min_length="7", pw_min_length_mfa="0", pw_composition="letter_digit", pw_history="0", pw_max_age_days="0", pw_blocklist="on")); assert "between" in r.headers["location"], r.headers["location"]; assert setting("pw_min_length") is None
    r = post(plat, "/settings/password-policy", dict(pw_min_length="14", pw_min_length_mfa="9", pw_composition="four_classes", pw_history="3", pw_max_age_days="365"))
    assert r.status_code == 303 and setting("pw_min_length") == "14" and setting("pw_history") == "3" and setting("pw_composition") == "four_classes" and setting("pw_blocklist") == "off" and audited("password policy saved: %pw_min_length=14%")
    assert pp.policy()["length_mfa"] == (9, "setting") and pf.live("pw_composition") == "four_classes" and pf.live("pw_blocklist") is False; ok("saves are range-checked, written, audited and visible through the profile adapters")
    for k in ("pw_min_length", "pw_min_length_mfa", "pw_composition", "pw_history", "pw_max_age_days", "pw_blocklist"): setset(k, None)

    # ---- blocklist upload, break-glass
    assert sec.validate_new_password("Zebra-quartz-77") is None
    r = post(plat, "/settings/password-policy/blocklist", {"action": "upload"}, files={"file": ("bl.txt", b"# mine\nZebra-Quartz-77\nanother-bad-one-1\n", "text/plain")}); assert r.status_code == 303
    assert sec.validate_new_password("zebra-quartz-77") and sec.validate_new_password("Zebra-quartz-78") is None and audited("password policy: blocklist uploaded entries=2 sha256=%")
    assert post(tadm, "/settings/password-policy/blocklist", {"action": "upload"}, page="/me/password", files={"file": ("bl.txt", b"x\n", "text/plain")}).status_code == 403
    post(plat, "/settings/password-policy/blocklist", {"action": "remove"}, files={"file": ("e.txt", b"", "text/plain")}); assert sec.validate_new_password("zebra-quartz-77") is None; ok("an uploaded blocklist adds to the shipped one, is audited, admin only and removable")
    r = post(plat, "/settings/password-policy/break-glass", {"username": "bob", "on": "1"}); assert urow("bob")["break_glass"] == 1 and audited("password policy: break-glass set for bob")
    post(plat, "/settings/password-policy/break-glass", {"username": "bob", "on": ""}); assert not urow("bob")["break_glass"]; ok("break-glass is set and cleared by a platform administrator with an audit line")

    # ---- MFA required by a profile; exemptions
    mfa.user_needs_mfa_enroll = mfa_orig; assign("identity-63b4")
    assert mfa.user_needs_mfa_enroll(urow("padm")) and not mfa.user_needs_mfa_enroll(urow("bob")); ex("UPDATE users SET break_glass=1 WHERE username='padm'")
    assert not mfa.user_needs_mfa_enroll(urow("padm")); ex("UPDATE users SET break_glass=0 WHERE username='padm'"); ex("UPDATE users SET active=0 WHERE username='padm2'")
    assert not mfa.user_needs_mfa_enroll(urow("padm")); ex("UPDATE users SET active=1 WHERE username='padm2'"); ok("a profile that requires MFA sends administrators to enrollment, except break-glass and the last administrator")

    # ---- lockout fallback and preview
    assign("stig-legacy"); setset("sec_lock_threshold_account", None); setset("sec_lock_max_minutes", None); os.environ.pop("MMIT_LOCK_THRESHOLD_ACCOUNT", None)
    la, ls = pf.param(None, "lockout_attempts")[0], pf.param(None, "lockout_seconds")[0]
    assert ag.setting("sec_lock_threshold_account") == str(la) and ag.setting("sec_lock_max_minutes") == str(-(-ls // 60)); setset("sec_lock_threshold_account", "7"); assert ag.setting("sec_lock_threshold_account") == "7"; setset("sec_lock_threshold_account", None)
    assign(None); assert ag.setting("sec_lock_threshold_account") == ag.DEFAULTS["sec_lock_threshold_account"]; ok("lockout follows setting, then profile parameter, then default")
    ex("UPDATE users SET pw_changed_ts=? WHERE username='bob'", ("2019-01-01 00:00:00",)); ex("UPDATE users SET break_glass=1 WHERE username='bg1'")
    pl = pf.plan("stig-legacy", "platform", None, "apply"); w = {r["key"]: r["warn"] for r in pl["rows"]}
    assert "longer than now" in w["pw_min_length"] or pf.live("pw_min_length") >= 15; txt = " ".join(pl["impact"]); assert "exempt" in txt and "bg1" in txt, pl["impact"]
    assert any("without MFA" in i for i in pl["impact"]) and any("older than" in i for i in pl["impact"]); ok("the preview warns about forced changes, MFA enrollment, expiry and exempt accounts")
    pl = pf.plan("identity-63b4", "platform", None, "assess_only"); assert pl["impact"] == []
    ex("UPDATE users SET break_glass=0 WHERE username='bg1'")

    # ---- first run: administrator MFA on by default, acknowledged opt-out
    ex("DELETE FROM users"); ex("DELETE FROM settings WHERE k='sec_require_mfa_admins'")
    with TestClient(app) as fa:
        m = re.search(r'name="csrf_token" value="([^"]+)"', fa.get("/setup/first-admin").text); c0 = m.group(1)
        r = fa.post("/setup/first-admin", data={"username": "root1", "password": "short", "password2": "short", "csrf_token": c0}, follow_redirects=False); assert r.status_code == 400 and not q("SELECT 1 FROM users", one=True)
        r = fa.post("/setup/first-admin", data={"username": "root1", "password": "Password1234", "password2": "Password1234", "csrf_token": c0}, follow_redirects=False); assert r.status_code == 400
        r = fa.post("/setup/first-admin", data={"username": "root1", "password": "Root-first-12345", "password2": "Root-first-12345", "csrf_token": c0}, follow_redirects=False)
        assert r.status_code == 303 and "/settings/mfa" in r.headers["location"] and setting("sec_require_mfa_admins") == "on" and urow("root1")["pw_changed_ts"] and audited("first-admin: MFA for administrators required%"); ok("first run requires administrator MFA and sends the new admin to enrollment")
    ex("DELETE FROM users"); setset("sec_require_mfa_admins", None)
    with TestClient(app) as fb:
        c0 = re.search(r'name="csrf_token" value="([^"]+)"', fb.get("/setup/first-admin").text).group(1)
        r = fb.post("/setup/first-admin", data={"username": "root2", "password": "Root-first-12345", "password2": "Root-first-12345", "mfa_optout": "1", "csrf_token": c0}, follow_redirects=False)
        assert r.status_code == 303 and "/settings/mfa" not in r.headers["location"] and setting("sec_require_mfa_admins") == "off" and audited("first-admin: MFA for administrators declined%"); ok("the opt-out needs the acknowledgment checkbox and is audited")
print("ALL PASS")
