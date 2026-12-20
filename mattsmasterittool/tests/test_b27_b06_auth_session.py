"""Comprehensive B-27 (Session Hardening) + B-06 (NIST SP 800-63B-4 Password & MFA Alignment) pytest suite.

Offline, isolated temp DB (cleaned up via atexit), synthetic RFC 5737 IPs only, zero external network calls."""
from __future__ import annotations

import atexit
import os
import re
import shutil
import tempfile
import time
from unittest import mock

import bcrypt
import pytest
from fastapi.testclient import TestClient

_TMP = tempfile.mkdtemp(prefix="mmit-b27-b06-")
atexit.register(lambda: shutil.rmtree(_TMP, ignore_errors=True))
os.environ["ITOPS_DB"] = os.path.join(_TMP, "t.db")
os.environ["DATA_DIR"] = _TMP
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from app import authguard as ag, pwhash, security as sec  # noqa: E402
from app.db import checkpw, ex, hashpw, now, q  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import mfa as _mfa, pwpolicy as pp, sessions as ss  # noqa: E402

PW = "CorrectHorseBattery2026!"
_USERS_READY = False


def _set(k: str, v: str | None) -> None:
    if v is None:
        ex("DELETE FROM settings WHERE k=?", (k,))
    else:
        ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    ag.flush_cache()
    ss._C["t"] = 0.0


def _csrf(html: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, f"CSRF token missing in HTML snippet: {html[:200]}"
    return m.group(1)


def _ack_banners(cl: TestClient, nxt: str = "/") -> None:
    for path in ("/banner", "/banner/after"):
        r = cl.get(f"{path}?next={nxt}")
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r.text)
        if m:
            cl.post(f"{path}/ack", data={"agree": "1", "next": nxt, "csrf_token": m.group(1)}, follow_redirects=False)


def _login(cl: TestClient, username: str, password: str = PW):
    r0 = cl.get("/login")
    tok = _csrf(r0.text)
    return cl.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)


def _get_live(cl: TestClient, path: str = "/me/sessions"):
    r = cl.get(path, follow_redirects=False)
    if r.status_code == 303 and "/banner" in (r.headers.get("location") or ""):
        _ack_banners(cl, path)
        r = cl.get(path, follow_redirects=False)
    return r


def _post_csrf(cl: TestClient, url: str, data: dict | None = None, page: str = "/me/sessions", **kw):
    r = _get_live(cl, page)
    tok = _csrf(r.text)
    return cl.post(url, data=dict(data or {}, csrf_token=tok), headers={"x-csrf-token": tok}, follow_redirects=False, **kw)


def _audited(like: str) -> bool:
    return bool(q("SELECT 1 FROM audit WHERE action LIKE ?", (like,), one=True))


@pytest.fixture(scope="module", autouse=True)
def _bootstrap():
    global _USERS_READY
    with TestClient(app) as _:
        if not _USERS_READY:
            ss.migrate()
            _mfa.migrate()
            pp.migrate()
            for un, grp, pa in (
                ("padm_b27", "Admin", 1),
                ("tadm_b27", "Helpdesk", 0),
                ("usr_b27", "Server", 0),
                ("mfa_usr", "Server", 0),
                ("adm_mfa_opt", "Admin", 1),
            ):
                if not q("SELECT 1 FROM users WHERE username=?", (un,), one=True):
                    ex(
                        "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
                        (un, hashpw(PW), un, f"{un}@example.invalid", grp, pa),
                    )
            org = q("SELECT id FROM orgs WHERE name='TestOrgB27'", one=True)
            oid = org["id"] if org else ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("TestOrgB27", None, now()))
            if not q("SELECT 1 FROM org_members WHERE username='tadm_b27' AND org_id=?", (oid,), one=True):
                ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tadm_b27", oid, "tenant_admin"))
            _USERS_READY = True
        yield


@pytest.fixture(autouse=True)
def _clean_settings():
    for k in (
        "session_limit_policy",
        "session_concurrent_max",
        "session_limit_admin",
        "session_limit_tenant_admin",
        "session_limit_user",
        "session_lock_minutes",
        "session_lock_minutes_admin",
        "session_lock_minutes_tenant_admin",
        "session_lock_minutes_user",
        "session_abs_minutes_admin",
        "session_abs_minutes_tenant_admin",
        "session_abs_minutes_user",
        "sec_session_absolute_hours",
        "sec_session_idle_minutes",
        "sec_require_mfa_admins",
        "pw_nist_63b4",
        "pw_min_length",
        "pw_min_length_mfa",
        "pw_composition",
        "pw_history",
        "pw_blocklist",
    ):
        _set(k, None)
    ex("DELETE FROM user_sessions")
    ex("DELETE FROM revoked_session")
    ex("DELETE FROM auth_fail")
    ex("DELETE FROM auth_lock")
    ex("UPDATE users SET mfa_optout_ack_at=NULL, mfa_optout_reason=NULL, must_change_pw=0")
    yield


# ==================================================================== B-27 Tests
def test_b27_concurrent_eviction_and_rejection():
    _set("session_concurrent_max", "2")
    _set("session_limit_policy", "evict")

    c1, c2, c3 = TestClient(app), TestClient(app), TestClient(app)
    assert _login(c1, "usr_b27").status_code == 303
    assert _login(c2, "usr_b27").status_code == 303
    assert _get_live(c1).status_code == 200
    assert _get_live(c2).status_code == 200

    # 3rd login evicts oldest (c1) and writes audit event
    assert _login(c3, "usr_b27").status_code == 303
    assert _get_live(c1).status_code == 303
    assert _get_live(c2).status_code == 200
    assert _get_live(c3).status_code == 200
    assert _audited("session ended: concurrent-session limit (2) reached for usr_b27%")

    # Switch to reject policy: 4th login is rejected with 403 while c2 and c3 stay alive
    _set("session_limit_policy", "reject")
    c4 = TestClient(app)
    r4 = _login(c4, "usr_b27")
    assert r4.status_code == 403
    assert "Maximum concurrent sessions reached" in r4.text
    assert _audited("session rejected: concurrent-session limit (2) reached for usr_b27 (policy=reject)")
    assert _get_live(c2).status_code == 200
    assert _get_live(c3).status_code == 200

    # Logging out c2 frees a slot so c4 can now sign in
    c2.get("/logout", follow_redirects=False)
    assert _login(c4, "usr_b27").status_code == 303
    assert _get_live(c4).status_code == 200


def test_b27_cookie_max_age_exceeds_8h_cap():
    _set("sec_session_absolute_hours", "24")
    _set("sec_session_idle_minutes", "1440")
    c = TestClient(app)
    r = _login(c, "usr_b27")
    assert r.status_code == 303
    set_cookies = r.headers.get_list("set-cookie")
    joined = "; ".join(set_cookies)
    m = re.search(r"Max-Age=(\d+)", joined, re.IGNORECASE)
    assert m, f"No Max-Age found in Set-Cookie: {joined}"
    assert int(m.group(1)) >= 24 * 3600 > 8 * 3600

    # 10 hours later session remains valid
    assert _get_live(c).status_code == 200
    real_time = time.time
    with mock.patch("time.time", lambda: real_time() + 10 * 3600):
        assert _get_live(c).status_code == 200


def test_b27_last_signin_and_failed_count_display():
    c1 = TestClient(app)
    assert _login(c1, "usr_b27").status_code == 303
    assert _get_live(c1).status_code == 200

    # Record 2 failed attempts from RFC 5737 address
    ex(
        "INSERT INTO auth_event(ts,kind,ip,username,detail) VALUES(?,?,?,?,?)",
        (time.time() + 1, "LOGIN_FAIL", "198.51.100.42", "usr_b27", "bad_credentials"),
    )
    ex(
        "INSERT INTO auth_event(ts,kind,ip,username,detail) VALUES(?,?,?,?,?)",
        (time.time() + 2, "LOGIN_FAIL", "203.0.113.19", "usr_b27", "bad_credentials"),
    )
    ex("UPDATE users SET last_login_ip='192.0.2.55' WHERE username='usr_b27'")

    c2 = TestClient(app)
    assert _login(c2, "usr_b27").status_code == 303
    page = _get_live(c2, "/me/sessions")
    assert page.status_code == 200
    assert "Last sign-in:" in page.text
    assert "192.0.2.55" in page.text
    assert "2 failed attempt(s)" in page.text

    # On subsequent view, one-time banner disappears, but /me/sessions card still displays previous login + failed count
    page2 = _get_live(c2, "/me/sessions")
    assert "Last sign-in:" not in page2.text
    assert "Before this one:" in page2.text
    assert "192.0.2.55" in page2.text
    assert "2</b> failed attempt(s)" in page2.text


def test_b27_idle_lock_unlock_vs_logout_and_session_lock_alias():
    _set("session_lock_minutes", "1")
    _set("sec_session_idle_minutes", "60")
    c = TestClient(app)
    assert _login(c, "usr_b27").status_code == 303
    assert _get_live(c, "/me/sessions").status_code == 200
    uid = q("SELECT id FROM users WHERE username='usr_b27'", one=True)["id"]
    sid = q("SELECT sid FROM user_sessions WHERE uid=? ORDER BY created DESC", (uid,), one=True)["sid"]

    # Advance clock past 1-min idle lock (well below 60-min idle sign-out)
    real_time = time.time
    skew = [120]
    with mock.patch("time.time", lambda: real_time() + skew[0]):
        r = _get_live(c, "/me/sessions")
        assert r.status_code == 303
        assert r.headers["location"].startswith("/lock?next=")
        row = q("SELECT state, locked_at FROM user_sessions WHERE sid=?", (sid,), one=True)
        assert row["state"] == "locked" and row["locked_at"] is not None
        assert not q("SELECT 1 FROM revoked_session WHERE sid=?", (sid,), one=True)

        # GET /session/lock renders CSP-safe unlock page with username & sign-out link
        rl = c.get("/session/lock?next=/me/sessions", follow_redirects=False)
        assert rl.status_code == 200
        assert "usr_b27" in rl.text
        assert "/logout" in rl.text
        tok = _csrf(rl.text)

        # Wrong password rejected with 401
        rbad = c.post("/session/lock", data={"password": "WrongPassword99!", "next": "/me/sessions", "csrf_token": tok}, follow_redirects=False)
        assert rbad.status_code == 401

        # Correct password unlocks, clears locked_at, blocks open redirect (//evil.invalid -> /)
        rok = c.post("/session/lock", data={"password": PW, "next": "//evil.invalid/phish", "csrf_token": tok}, follow_redirects=False)
        assert rok.status_code == 303
        assert rok.headers["location"] == "/"
        row2 = q("SELECT state, locked_at FROM user_sessions WHERE sid=?", (sid,), one=True)
        assert row2["state"] == "active" and row2["locked_at"] is None
        assert _get_live(c, "/me/sessions").status_code == 200

        # Manual lock via /session/lock/now (monotonic clock so signed cookie stays valid)
        rm = _post_csrf(c, "/session/lock/now", page="/me/sessions")
        assert rm.status_code == 303
        assert q("SELECT state FROM user_sessions WHERE sid=?", (sid,), one=True)["state"] == "locked"

        # Full logout revokes session immediately
        c.get("/logout", follow_redirects=False)
        assert q("SELECT 1 FROM revoked_session WHERE sid=?", (sid,), one=True)
        assert q("SELECT state, reason FROM user_sessions WHERE sid=?", (sid,), one=True)["reason"] == "logout"


def test_b27_per_role_limits_timeouts_ui_and_api():
    padm = TestClient(app)
    assert _login(padm, "padm_b27").status_code == 303
    assert _get_live(padm, "/settings/sessions").status_code == 200

    # Configure per-role limits & timeouts via UI
    r = _post_csrf(
        padm,
        "/settings/sessions",
        {
            "session_limit_policy": "reject",
            "session_concurrent_max": "5",
            "session_limit_admin": "2",
            "session_limit_tenant_admin": "3",
            "session_limit_user": "4",
            "session_lock_minutes": "30",
            "session_lock_minutes_admin": "1",
            "session_lock_minutes_tenant_admin": "5",
            "session_lock_minutes_user": "15",
            "session_abs_minutes_admin": "10",
            "session_abs_minutes_tenant_admin": "60",
            "session_abs_minutes_user": "120",
        },
        page="/settings/sessions",
    )
    assert r.status_code == 303

    # Verify via GET /api/v1/auth/sessions/policy
    api_r = padm.get("/api/v1/auth/sessions/policy")
    assert api_r.status_code == 200
    body = api_r.json()
    assert body["session_limit_policy"] == "reject"
    assert body["session_limit_admin"] == 2
    assert body["session_lock_minutes_admin"] == 1
    assert body["session_abs_minutes_admin"] == 10
    assert body["session_abs_minutes_user"] == 120

    # Update via PUT /api/v1/auth/sessions/policy (CSRF header for session auth)
    tok = _csrf(_get_live(padm, "/settings/sessions").text)
    put_r = padm.put(
        "/api/v1/auth/sessions/policy",
        json={"session_limit_policy": "evict", "session_abs_minutes_admin": 5},
        headers={"x-csrf-token": tok},
    )
    assert put_r.status_code == 200
    assert put_r.json()["session_limit_policy"] == "evict"
    assert put_r.json()["session_abs_minutes_admin"] == 5

    # Verify per-role idle lock (admin=1m locks at 90s; user=15m stays unlocked at 90s)
    usr = TestClient(app)
    assert _login(usr, "usr_b27").status_code == 303
    assert _get_live(usr, "/me/sessions").status_code == 200
    real_time = time.time
    with mock.patch("time.time", lambda: real_time() + 90):
        assert _get_live(padm, "/settings/sessions").status_code == 303  # locked at 90s (>60s)
        assert _get_live(usr, "/me/sessions").status_code == 200        # unlocked at 90s (<15m)

    # Verify per-role absolute timeout (admin=5m expires at 360s; user=120m stays alive at 360s)
    _set("session_lock_minutes_admin", "0")
    _set("session_lock_minutes", "0")
    _set("sec_session_idle_minutes", "1440")
    padm2 = TestClient(app)
    assert _login(padm2, "padm_b27").status_code == 303
    assert _get_live(padm2, "/settings/sessions").status_code == 200
    with mock.patch("time.time", lambda: real_time() + 360):
        ra = _get_live(padm2, "/settings/sessions")
        assert ra.status_code == 303 and "/login" in ra.headers["location"]
        assert _get_live(usr, "/me/sessions").status_code == 200


# ==================================================================== B-06 Tests
def test_b06_nist_63b4_lengths_and_composition_off_by_default():
    _set("pw_nist_63b4", "on")
    # Single-factor: 15-char minimum, NO composition rules required (all-lowercase passphrase OK)
    assert sec.validate_new_password("fourteencharss", "alice") is not None
    assert sec.validate_new_password("correcthorsebat", "alice") is None  # 15 chars, lowercase only

    # MFA user: 8-char minimum, NO composition rules required
    ex("UPDATE users SET totp_enabled=1, totp_secret='JBSWY3DPEHPK3PXP' WHERE username='mfa_usr'")
    u_mfa = q("SELECT * FROM users WHERE username='mfa_usr'", one=True)
    assert sec.validate_new_password("sevench", "mfa_usr", u_mfa) is not None
    assert sec.validate_new_password("eightchr", "mfa_usr", u_mfa) is None

    # Optional legacy composition toggle works when NIST 63B-4 is off and four_classes is selected
    _set("pw_nist_63b4", "off")
    _set("pw_composition", "four_classes")
    assert sec.validate_new_password("alllowercasepassphrase", "alice") is not None
    assert sec.validate_new_password("ValidPass123!xyz", "alice") is None


def test_b06_offline_blocklist_and_custom_upload():
    _set("pw_nist_63b4", "on")
    _set("pw_blocklist", "on")

    # Shipped blocklist (case-insensitive, stripped, and simple trailing variant)
    assert sec.validate_new_password("password1234567", "alice") is not None
    assert sec.validate_new_password("  Password1234567  ", "alice") is not None
    assert sec.validate_new_password("correcthorsebat", "alice") is None
    # Username substring rejected
    assert sec.validate_new_password("alice_super_pw", "alice_super_pw") is not None

    # Platform admin uploads custom blocklist in settings
    padm = TestClient(app)
    assert _login(padm, "padm_b27").status_code == 303
    tok = _csrf(_get_live(padm, "/settings/password-policy").text)
    ru = padm.post(
        "/settings/password-policy/blocklist",
        data={"csrf_token": tok},
        files={"file": ("custom.txt", b"acmecorp-internal-passphrase\nsecret-lab-phrase\n", "text/plain")},
        headers={"x-csrf-token": tok},
        follow_redirects=False,
    )
    assert ru.status_code == 303
    assert sec.validate_new_password("acmecorp-internal-passphrase", "alice") is not None
    assert sec.validate_new_password("ACMECORP-INTERNAL-PASSPHRASE!", "alice") is not None


def test_b06_password_history_reuse_rejection():
    _set("pw_nist_63b4", "on")
    _set("pw_history", "3")
    uid = q("SELECT id FROM users WHERE username='usr_b27'", one=True)["id"]
    ex("DELETE FROM pw_history WHERE user_id=?", (uid,))

    p1 = "FirstUniquePassphraseAlpha"
    p2 = "SecondUniquePassphraseBravo"
    p3 = "ThirdUniquePassphraseCharlie"
    p4 = "FourthUniquePassphraseDelta"

    pp.set_password(uid, p1)
    pp.set_password(uid, p2)
    pp.set_password(uid, p3)

    # Current (p3) and previous 2 (p2, p1) are rejected; p4 is accepted
    assert pp.check_history(uid, p3) is not None
    assert pp.check_history(uid, p2) is not None
    assert pp.check_history(uid, p1) is not None
    assert pp.check_history(uid, p4) is None

    # Restore original test password
    pp.set_password(uid, PW)


def test_b06_long_password_100_chars_non_truncation_and_legacy_bcrypt_compat():
    _set("pw_nist_63b4", "on")
    prefix72 = "a" * 72
    pw100_a = prefix72 + "X" * 28
    pw100_b = prefix72 + "Y" * 28
    assert len(pw100_a) == 100 and len(pw100_b) == 100

    # Validation accepts 100-char password
    assert sec.validate_new_password(pw100_a, "alice") is None

    # Hashing transparently avoids bcrypt 72-byte truncation
    h100 = pwhash.hashpw(pw100_a)
    assert h100.startswith("$pbkdf2-sha256$")
    assert checkpw(pw100_a, h100) is True
    assert checkpw(pw100_b, h100) is False
    assert checkpw(prefix72, h100) is False

    # Backwards-compatible verification of legacy bcrypt hashes
    leg_pw = "LegacyBcryptPass99!"
    leg_hash = bcrypt.hashpw(leg_pw.encode(), bcrypt.gensalt()).decode()
    assert checkpw(leg_pw, leg_hash) is True
    assert checkpw("WrongLegacyPass99!", leg_hash) is False


def test_b06_admin_mfa_required_and_acknowledged_optout():
    _set("sec_require_mfa_admins", "on")
    c = TestClient(app)
    r = _login(c, "adm_mfa_opt")
    assert r.status_code == 303
    assert "/settings/mfa" in r.headers["location"]

    # Blocked from normal pages until MFA enrolled or opt-out acknowledged
    r_home = _get_live(c, "/settings/sessions")
    assert r_home.status_code == 303 and "/settings/mfa" in r_home.headers["location"]

    # MFA page offers explicit risk acknowledgment opt-out
    rmfa = _get_live(c, "/settings/mfa")
    assert rmfa.status_code == 200
    assert "Temporary administrator opt-out" in rmfa.text

    # Submitting without ack checkbox does not opt out
    r_noack = _post_csrf(c, "/settings/mfa/optout", {"reason": "testing"}, page="/settings/mfa")
    assert r_noack.status_code == 303
    assert not q("SELECT mfa_optout_ack_at FROM users WHERE username='adm_mfa_opt'", one=True)["mfa_optout_ack_at"]

    # Submitting with ack=1 records opt-out on user, writes audit log, and unlocks admin navigation
    r_ack = _post_csrf(c, "/settings/mfa/optout", {"ack": "1", "reason": "hardware key arriving Monday"}, page="/settings/mfa")
    assert r_ack.status_code == 303
    row = q("SELECT mfa_optout_ack_at, mfa_optout_reason FROM users WHERE username='adm_mfa_opt'", one=True)
    assert row["mfa_optout_ack_at"] and row["mfa_optout_reason"] == "hardware key arriving Monday"
    assert _audited("admin MFA opt-out acknowledged: hardware key arriving Monday")

    # Banner displays on /settings/mfa and admin can now access /settings/sessions
    rmfa2 = _get_live(c, "/settings/mfa")
    assert "Administrator MFA opt-out acknowledged" in rmfa2.text
    assert _get_live(c, "/settings/sessions").status_code == 200

    # Clearing opt-out re-enforces MFA enrollment
    r_clr = _post_csrf(c, "/settings/mfa/optout/clear", page="/settings/mfa")
    assert r_clr.status_code == 303
    assert _audited("admin MFA opt-out cleared")
    r_blocked = _get_live(c, "/settings/sessions")
    assert r_blocked.status_code == 303 and "/settings/mfa" in r_blocked.headers["location"]
