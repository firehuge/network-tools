"""B-06 tests: NIST SP 800-63B-4 Password/MFA polish and Opt-in WebAuthn/FIDO2 passkeys & security keys.

Offline, isolated temp DB, real ECDSA P-256 authenticator keypair, zero external network calls."""
from __future__ import annotations

import atexit
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import tempfile
import time

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

_TMP = tempfile.mkdtemp(prefix="mmit-b06-")
atexit.register(lambda: shutil.rmtree(_TMP, ignore_errors=True))
os.environ["ITOPS_DB"] = os.path.join(_TMP, "t.db")
os.environ["DATA_DIR"] = _TMP
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from app import db  # noqa: E402
from app.db import checkpw, ex, hashpw, q  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import auditlog, init13, mfa as _mfa, pwpolicy, tenancy as ten, webauthn  # noqa: E402

_mfa.user_needs_mfa_enroll = lambda u: False

ADMIN_PW = "AdminBreakGlass!2026"
USER_PW = "RegularUserPass!2026"
ORIGIN = "http://testserver"
RP_ID = "testserver"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _csrf_from_html(html: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


def _login_client(username: str, password: str) -> tuple[TestClient, str]:
    c = TestClient(app, base_url=ORIGIN)
    r = c.get("/login")
    assert r.status_code == 200
    tok = _csrf_from_html(r.text)
    r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303), f"Login failed: {r.status_code} {r.text[:200]}"
    r2 = c.get("/me/security-keys")
    assert r2.status_code == 200
    return c, _csrf_from_html(r2.text)


class FakeP256Authenticator:
    """Real ECDSA P-256 WebAuthn authenticator for offline registration and assertion tests."""

    def __init__(self, rp_id: str = RP_ID, origin: str = ORIGIN):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = secrets.token_bytes(32)
        self.rp_id = rp_id
        self.origin = origin
        self.sign_count = 0

    def _cose_pubkey_bytes(self) -> bytes:
        nums = self.priv.public_key().public_numbers()
        x = nums.x.to_bytes(32, "big")
        y = nums.y.to_bytes(32, "big")
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y})

    def make_attestation(self, challenge: str, rp_id: str | None = None, origin: str | None = None, flags: int = 0x45) -> dict:
        rp = rp_id or self.rp_id
        orig = origin or self.origin
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": orig}).encode("utf-8")
        rp_hash = hashlib.sha256(rp.encode("utf-8")).digest()
        aaguid = b"\x00" * 16
        cose_pub = self._cose_pubkey_bytes()
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", self.sign_count) + aaguid + struct.pack(">H", len(self.cred_id)) + self.cred_id + cose_pub
        att_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": _b64u(self.cred_id),
            "rawId": _b64u(self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64u(cd),
                "attestationObject": _b64u(att_obj),
            },
        }

    def make_assertion(
        self,
        challenge: str,
        sign_count: int | None = None,
        rp_id: str | None = None,
        origin: str | None = None,
        tamper_sig: bool = False,
        flags: int = 0x05,
    ) -> dict:
        rp = rp_id or self.rp_id
        orig = origin or self.origin
        if sign_count is None:
            self.sign_count += 1
            sc = self.sign_count
        else:
            sc = sign_count
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": orig}).encode("utf-8")
        rp_hash = hashlib.sha256(rp.encode("utf-8")).digest()
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sc)
        signed = auth_data + hashlib.sha256(cd).digest()
        sig = self.priv.sign(signed, ec.ECDSA(hashes.SHA256()))
        if tamper_sig:
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        return {
            "id": _b64u(self.cred_id),
            "rawId": _b64u(self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64u(cd),
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(sig),
            },
        }


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    db.init()
    init13()
    ex("DELETE FROM users")
    ex("INSERT INTO users(username, pw_hash, name, email, groups, source, active, platform_admin) VALUES(?,?,?,?,?,'local',1,1)",
       ("admin", hashpw(ADMIN_PW), "Platform Admin", "admin@example.com", "Admin"))
    ex("INSERT INTO users(username, pw_hash, name, email, groups, source, active, platform_admin) VALUES(?,?,?,?,?,'local',1,0)",
       ("alice", hashpw(USER_PW), "Alice Operator", "alice.ops@example.com", "Network"))
    ex("INSERT INTO users(username, pw_hash, name, email, groups, source, active, platform_admin) VALUES(?,?,?,?,?,'local',1,0)",
       ("bob", hashpw(USER_PW), "Bob Analyst", "bob.sec@example.com", "Network"))
    ex("INSERT INTO users(username, pw_hash, name, email, groups, source, active, platform_admin) VALUES(?,?,?,?,?,'local',0,0)",
       ("disabled_user", hashpw(USER_PW), "Disabled User", "disabled@example.com", "Network"))
    yield


def _create_api_token(scopes: str) -> str:
    org = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    if not org:
        ex("INSERT INTO orgs(name) VALUES('TestOrg')")
        org = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    raw = "mmit_b06_" + hashlib.sha256(f"{scopes}-{time.time()}".encode()).hexdigest()[:32]
    h = hashlib.sha256(raw.encode()).hexdigest()
    ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
        (h, "b06-client-" + scopes, org["id"], scopes, time.time() + 3600),
    )
    return raw


# ------------------------------------------------------------------ NIST 800-63B-4 Password Policy Tests
def test_nist_63b4_lengths_composition_rotation_and_long_passphrase():
    admin_c, csrf = _login_client("admin", ADMIN_PW)
    # Enable NIST 800-63B-4 profile via UI POST (CSRF + platform admin)
    r = admin_c.post(
        "/settings/password-policy",
        data={
            "csrf_token": csrf,
            "pw_nist_63b4": "on",
            "pw_min_length": "15",
            "pw_min_length_mfa": "8",
            "pw_composition": "four_classes",  # must be ignored in 63B-4 mode
            "pw_history": "5",
            "pw_max_age_days": "30",  # periodic rotation must be ignored in 63B-4 mode
            "pw_blocklist": "on",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303

    alice = q("SELECT * FROM users WHERE username='alice'", one=True)
    # Single-factor: 14 chars rejected, 15-char all-lowercase passphrase accepted (legacy composition dropped!)
    assert pwpolicy.validate("fourteenletter", "alice", alice) is not None
    assert pwpolicy.validate("correcthorsebat", "alice", alice) is None

    # 64+ char (and >72 byte) passphrase accepted and hashed without truncation
    long_pw = "correct horse battery staple purple monkey dishwasher solar flare nebula 2026"
    assert len(long_pw) > 72
    assert pwpolicy.validate(long_pw, "alice", alice) is None
    pwpolicy.set_password(alice["id"], long_pw)
    stored_hash = q("SELECT pw_hash FROM users WHERE id=?", (alice["id"],), one=True)["pw_hash"]
    assert checkpw(long_pw, stored_hash) is True
    assert checkpw(long_pw[:-1] + "X", stored_hash) is False

    # Periodic rotation disabled in 63B-4 mode
    ex("UPDATE users SET pw_changed_ts='2020-01-01 00:00:00', must_change_pw=0 WHERE id=?", (alice["id"],))
    alice_refreshed = q("SELECT * FROM users WHERE id=?", (alice["id"],), one=True)
    assert pwpolicy.on_login(alice_refreshed, long_pw) is None

    # With TOTP MFA active: 7 chars rejected, 8 chars accepted
    ex("UPDATE users SET totp_enabled=1, totp_secret='JBSWY3DPEHPK3PXP' WHERE id=?", (alice["id"],))
    alice_mfa = q("SELECT * FROM users WHERE id=?", (alice["id"],), one=True)
    assert pwpolicy.validate("sevench", "alice", alice_mfa) is not None
    assert pwpolicy.validate("eightchr", "alice", alice_mfa) is None
    ex("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", (alice["id"],))


def test_offline_blocklist_context_upload_and_history():
    admin_c, csrf = _login_client("admin", ADMIN_PW)
    alice = q("SELECT * FROM users WHERE username='alice'", one=True)

    # Shipped blocklist entry rejected (case-insensitive) and never logged in plaintext
    shipped_sample = next(iter(p for p in pwpolicy.blocklist() if len(p) >= 8), "password123")
    # Temporarily test with MFA so 8+ char shipped entry hits blocklist check
    ex("UPDATE users SET totp_enabled=1, totp_secret='JBSWY3DPEHPK3PXP' WHERE id=?", (alice["id"],))
    alice_mfa = q("SELECT * FROM users WHERE id=?", (alice["id"],), one=True)
    err = pwpolicy.validate(shipped_sample.upper(), "alice", alice_mfa)
    assert err and "commonly used" in err.lower()

    # Context word rejection: username and email local-part ("alice.ops")
    assert pwpolicy.validate("alice.ops12", "alice", alice_mfa) is not None
    assert pwpolicy.validate("alice123", "alice", alice_mfa) is not None

    # Bounded admin blocklist upload: reject disallowed extension
    r_bad_ext = admin_c.post(
        "/settings/password-policy/blocklist",
        data={"csrf_token": csrf, "action": "upload"},
        files={"file": ("bad.exe", b"custombreachedpassphrase\n", "application/octet-stream")},
    )
    assert r_bad_ext.status_code == 400

    # Bounded admin blocklist upload: reject oversize (>5MB)
    r_big = admin_c.post(
        "/settings/password-policy/blocklist",
        data={"csrf_token": csrf, "action": "upload"},
        files={"file": ("big.txt", b"a" * (5 * 1024 * 1024 + 100), "text/plain")},
    )
    assert r_big.status_code == 413

    # Valid admin blocklist upload -> stored in SQLite and enforced
    custom_pw = "custombreachedpassphrase2026"
    r_ok = admin_c.post(
        "/settings/password-policy/blocklist",
        data={"csrf_token": csrf, "action": "upload"},
        files={"file": ("custom.txt", (custom_pw + "\n# comment\n").encode("utf-8"), "text/plain")},
        follow_redirects=False,
    )
    assert r_ok.status_code == 303
    assert q("SELECT entry FROM pw_blocklist_custom WHERE entry=?", (custom_pw,), one=True) is not None
    err2 = pwpolicy.validate(custom_pw, "alice", alice_mfa)
    assert err2 and "commonly used" in err2.lower()

    # Password history: set 3 passwords, reject reuse of recent ones, accept fresh password
    p1 = "historypassphraseone"
    p2 = "historypassphrasetwo"
    p3 = "historypassphrasethree"
    p4 = "historypassphrasefour"
    pwpolicy.set_password(alice["id"], p1)
    pwpolicy.set_password(alice["id"], p2)
    pwpolicy.set_password(alice["id"], p3)
    assert pwpolicy.check_history(alice["id"], p1) is not None
    assert pwpolicy.check_history(alice["id"], p2) is not None
    assert pwpolicy.check_history(alice["id"], p3) is not None
    assert pwpolicy.check_history(alice["id"], p4) is None

    # Verify plaintext passwords were NEVER logged in audit_log
    logs = q("SELECT action FROM audit")
    for row in logs:
        act = row["action"] or ""
        assert custom_pw not in act
        assert shipped_sample not in act
        assert p1 not in act

    ex("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", (alice["id"],))


# ------------------------------------------------------------------ Opt-in WebAuthn / FIDO2 Tests
def test_webauthn_opt_in_default_off_and_admin_rbac():
    # Disabled by default: /login has no passkey button, endpoints return 403
    pub = TestClient(app, base_url=ORIGIN)
    r_login = pub.get("/login")
    assert r_login.status_code == 200
    assert "Sign in with Passkey / Security Key" not in r_login.text
    pub_csrf = _csrf_from_html(r_login.text)
    r_dis = pub.post("/auth/webauthn/login/begin", json={"username": "bob"}, headers={"X-CSRF-Token": pub_csrf})
    assert r_dis.status_code == 403

    # Non-admin cannot toggle WebAuthn settings (RBAC 403)
    bob_c, bob_csrf = _login_client("bob", USER_PW)
    r_forbid = bob_c.post(
        "/settings/security/webauthn",
        data={"csrf_token": bob_csrf, "webauthn_enabled": "1"},
        follow_redirects=False,
    )
    assert r_forbid.status_code == 403

    # Platform admin enables WebAuthn with CSRF
    admin_c, admin_csrf = _login_client("admin", ADMIN_PW)
    r_sec = admin_c.get("/settings/security")
    assert r_sec.status_code == 200
    sec_csrf = _csrf_from_html(r_sec.text)
    r_save = admin_c.post(
        "/settings/security/webauthn",
        data={
            "csrf_token": sec_csrf,
            "webauthn_enabled": "1",
            "webauthn_rp_id": RP_ID,
            "webauthn_rp_name": "MMIT Lab",
            "webauthn_origins": ORIGIN,
        },
        follow_redirects=False,
    )
    assert r_save.status_code == 303
    assert webauthn.is_enabled() is True

    # Now /login shows the Passkey / Security Key button
    r_login2 = pub.get("/login")
    assert "Sign in with Passkey / Security Key" in r_login2.text


def test_webauthn_registration_login_replay_clone_revoke_and_mfa_threshold():
    bob_c, bob_csrf = _login_client("bob", USER_PW)
    bob = q("SELECT * FROM users WHERE username='bob'", one=True)
    # Before WebAuthn enrollment, Bob is single-factor (needs 15 chars under 63B-4)
    assert pwpolicy.validate("eightchr", "bob", bob) is not None

    auth = FakeP256Authenticator(rp_id=RP_ID, origin=ORIGIN)

    # 1. Registration begin -> wrong origin rejected
    r_beg_bad = bob_c.post("/auth/webauthn/register/begin", json={}, headers={"X-CSRF-Token": bob_csrf})
    assert r_beg_bad.status_code == 200
    bad_orig_cred = auth.make_attestation(r_beg_bad.json()["challenge"], origin="https://evil.example.com")
    r_fin_bad_orig = bob_c.post(
        "/auth/webauthn/register/finish",
        json={"label": "Bad Origin", "credential": bad_orig_cred},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert r_fin_bad_orig.status_code == 400

    # 2. Registration begin -> wrong RP ID rejected
    r_beg_rp = bob_c.post("/auth/webauthn/register/begin", json={}, headers={"X-CSRF-Token": bob_csrf})
    bad_rp_cred = auth.make_attestation(r_beg_rp.json()["challenge"], rp_id="wrong.example.com")
    r_fin_bad_rp = bob_c.post(
        "/auth/webauthn/register/finish",
        json={"label": "Bad RP", "credential": bad_rp_cred},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert r_fin_bad_rp.status_code == 400

    # 3. Registration happy path
    r_beg = bob_c.post("/auth/webauthn/register/begin", json={}, headers={"X-CSRF-Token": bob_csrf})
    assert r_beg.status_code == 200
    chal = r_beg.json()["challenge"]
    att_cred = auth.make_attestation(chal)
    r_fin = bob_c.post(
        "/auth/webauthn/register/finish",
        json={"label": "Bob YubiKey", "credential": att_cred},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert r_fin.status_code == 200, r_fin.text
    cred_db_id = r_fin.json()["id"]

    # 4. Single-use challenge replay rejected
    r_replay = bob_c.post(
        "/auth/webauthn/register/finish",
        json={"label": "Replay", "credential": att_cred},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert r_replay.status_code == 400

    # 5. Enrolled WebAuthn credential now qualifies Bob as MFA -> 8-char password allowed under 63B-4!
    assert pwpolicy.validate("eightchr", "bob", bob) is None

    # 6. Sign-in happy path (sign_count = 1)
    pub = TestClient(app, base_url=ORIGIN)
    pub_csrf = _csrf_from_html(pub.get("/login").text)
    r_lb = pub.post("/auth/webauthn/login/begin", json={"username": "bob"}, headers={"X-CSRF-Token": pub_csrf})
    assert r_lb.status_code == 200
    lchal = r_lb.json()["challenge"]
    assert len(r_lb.json()["allowCredentials"]) == 1
    assertion1 = auth.make_assertion(lchal, sign_count=1)
    r_lf = pub.post("/auth/webauthn/login/finish", json={"credential": assertion1}, headers={"X-CSRF-Token": pub_csrf})
    assert r_lf.status_code == 200, r_lf.text
    assert r_lf.json()["ok"] is True
    # Session is established
    assert pub.get("/me/security-keys", follow_redirects=False).status_code == 200

    # 7. Tampered signature rejected
    pub2 = TestClient(app, base_url=ORIGIN)
    pub2_csrf = _csrf_from_html(pub2.get("/login").text)
    lchal2 = pub2.post("/auth/webauthn/login/begin", json={"username": "bob"}, headers={"X-CSRF-Token": pub2_csrf}).json()["challenge"]
    bad_sig = auth.make_assertion(lchal2, sign_count=2, tamper_sig=True)
    r_bad_sig = pub2.post("/auth/webauthn/login/finish", json={"credential": bad_sig}, headers={"X-CSRF-Token": pub2_csrf})
    assert r_bad_sig.status_code == 401

    # 8. Sign-count rollback / cloned authenticator rejected & audited (stored is 1, sending 1 -> rejected!)
    lchal3 = pub2.post("/auth/webauthn/login/begin", json={"username": "bob"}, headers={"X-CSRF-Token": pub2_csrf}).json()["challenge"]
    clone_assert = auth.make_assertion(lchal3, sign_count=1)
    r_clone = pub2.post("/auth/webauthn/login/finish", json={"credential": clone_assert}, headers={"X-CSRF-Token": pub2_csrf})
    assert r_clone.status_code == 401
    assert "rollback" in r_clone.json()["error"].lower()
    clone_ev = q("SELECT * FROM audit WHERE action LIKE '%sign_count rollback%'", one=True)
    assert clone_ev is not None

    # 9. Inactive user rejected
    ex("UPDATE users SET active=0 WHERE id=?", (bob["id"],))
    lchal4 = pub2.post("/auth/webauthn/login/begin", json={"username": "bob"}, headers={"X-CSRF-Token": pub2_csrf}).json()["challenge"]
    inactive_assert = auth.make_assertion(lchal4, sign_count=5)
    r_inact = pub2.post("/auth/webauthn/login/finish", json={"credential": inactive_assert}, headers={"X-CSRF-Token": pub2_csrf})
    assert r_inact.status_code == 403
    ex("UPDATE users SET active=1 WHERE id=?", (bob["id"],))

    # 10. Revocation RBAC: Alice cannot revoke Bob's credential (403); Bob can revoke his own
    alice_c, alice_csrf = _login_client("alice", "historypassphrasethree")
    r_rev_forbid = alice_c.post("/auth/webauthn/revoke", json={"credential_id": cred_db_id}, headers={"X-CSRF-Token": alice_csrf})
    assert r_rev_forbid.status_code == 403

    r_rev = bob_c.post("/auth/webauthn/revoke", json={"credential_id": cred_db_id}, headers={"X-CSRF-Token": bob_csrf})
    assert r_rev.status_code == 200
    assert r_rev.json()["revoked"] is True

    # 11. Revoked credential rejected on login
    lchal5 = pub2.post("/auth/webauthn/login/begin", json={"username": "bob"}, headers={"X-CSRF-Token": pub2_csrf}).json()["challenge"]
    rev_assert = auth.make_assertion(lchal5, sign_count=6)
    r_rev_login = pub2.post("/auth/webauthn/login/finish", json={"credential": rev_assert}, headers={"X-CSRF-Token": pub2_csrf})
    assert r_rev_login.status_code == 401

    # 12. Hash-chained audit log integrity verified
    v = auditlog.verify()
    assert v.get("ok") is True, f"Audit chain verification failed: {v}"


def test_api_v1_auth_mfa_status_scope_and_no_secrets():
    c = TestClient(app, base_url=ORIGIN)
    # Unauthenticated -> 401
    assert c.get("/api/v1/auth/mfa/status").status_code == 401

    # Wrong scope -> 403
    wrong_tok = _create_api_token("assets:read")
    assert c.get("/api/v1/auth/mfa/status", headers={"Authorization": f"Bearer {wrong_tok}"}).status_code == 403

    # Valid admin:read token -> 200 with exact allow-listed fields
    ok_tok = _create_api_token("admin:read")
    r = c.get("/api/v1/auth/mfa/status", headers={"Authorization": f"Bearer {ok_tok}"})
    assert r.status_code == 200, r.text
    data = r.json()
    expected_keys = {
        "nist_63b4_enabled",
        "min_len_single_factor",
        "min_len_mfa",
        "blocklist_count",
        "history_count",
        "webauthn_enabled",
        "webauthn_enrolled_count",
    }
    assert set(data.keys()) == expected_keys
    assert data["nist_63b4_enabled"] is True
    assert data["min_len_single_factor"] == 15
    assert data["min_len_mfa"] == 8
    assert data["blocklist_count"] > 100
    assert data["history_count"] == 5
    assert data["webauthn_enabled"] is True
    assert isinstance(data["webauthn_enrolled_count"], int)
