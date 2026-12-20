"""B-20: FIPS mode runtime switch (MMIT_FIPS=1), PBKDF2-HMAC-SHA256 password hashing & audited transparent re-hash,
self-backup PBKDF2-HMAC-SHA256 + AES-256-GCM KDF, /compliance/crypto-inventory UI/CSV/JSON,
/api/v1/compliance/crypto-inventory scope & schema parity, and nginx FIPS/CNSA TLS profile checks.

Own isolated temp DB, RFC 5737 addresses only, zero network calls, full temp-dir cleanup."""
from __future__ import annotations

import csv
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

import bcrypt
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture(scope="module")
def env_app():
    tmpdir = tempfile.mkdtemp(prefix="mmit-b20-")
    old_env = {k: os.environ.get(k) for k in (
        "ITOPS_DB", "DATA_DIR", "ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4",
        "MMIT_FIPS", "MMIT_FIPS_STRICT", "MMIT_PASSWORD_HASH", "MMIT_BACKUP_CIPHER", "MMIT_TLS_PROFILE",
    )}
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "t.db")
    os.environ["DATA_DIR"] = tmpdir
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"
    for k in ("MMIT_FIPS", "MMIT_FIPS_STRICT", "MMIT_PASSWORD_HASH", "MMIT_BACKUP_CIPHER", "MMIT_TLS_PROFILE"):
        os.environ.pop(k, None)

    from fastapi.testclient import TestClient
    from app.main import app
    from app import fips, pwhash, db
    from app.p4 import selfbackup, cryptoadm, apiq, tenancy

    with TestClient(app) as client:
        yield {
            "tmpdir": tmpdir,
            "client": client,
            "app": app,
            "fips": fips,
            "pwhash": pwhash,
            "db": db,
            "selfbackup": selfbackup,
            "cryptoadm": cryptoadm,
            "apiq": apiq,
            "tenancy": tenancy,
        }

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    fips._S["t"] = 0
    pwhash._T["t"] = 0
    fips.apply_policy()
    shutil.rmtree(tmpdir, ignore_errors=True)


def _set_fips(fips_mod, pwhash_mod, val: str | None):
    if val is None:
        os.environ.pop("MMIT_FIPS", None)
    else:
        os.environ["MMIT_FIPS"] = val
    os.environ.pop("MMIT_FIPS_STRICT", None)
    fips_mod._S["t"] = 0
    pwhash_mod._T["t"] = 0
    fips_mod.apply_policy()


def _create_user(db_mod, username: str, password: str, groups: str, pw_hash_override: str | None = None, is_platform_admin: int = 0):
    h = pw_hash_override or db_mod.hashpw(password)
    db_mod.ex("DELETE FROM users WHERE username=?", (username,))
    db_mod.ex(
        "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw) "
        "VALUES(?,?,?,?,?,'local',?,0)",
        (username, h, username, f"{username}@example.invalid", groups, is_platform_admin),
    )


def _login(client, username: str, password: str):
    r = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r.text)
    csrf = m.group(1) if m else ""
    return client.post("/login", data={"username": username, "password": password, "csrf_token": csrf}, follow_redirects=False)


def test_mmit_fips_runtime_switch_and_algorithm_refusal(env_app):
    fips = env_app["fips"]
    pwhash = env_app["pwhash"]

    _set_fips(fips, pwhash, "0")
    assert fips.is_fips_mode() is False
    d_off = fips.detect()
    assert d_off["runtime_switch"] is False
    assert d_off["runtime_switch_source"] == "env:MMIT_FIPS"
    assert isinstance(d_off["non_fips_blockers"], list)
    assert fips.security_hash("md5", b"ok").hexdigest()
    assert fips.require_approved_algorithm("chacha20-poly1305", "test") == "chacha20-poly1305"

    _set_fips(fips, pwhash, "1")
    try:
        assert fips.is_fips_mode() is True
        assert fips.strict_enabled() is True
        d_on = fips.detect()
        assert d_on["runtime_switch"] is True
        assert d_on["runtime_switch_source"] == "env:MMIT_FIPS"
        assert "kernel_fips" in d_on and "openssl_fips" in d_on and "tls_profile" in d_on

        for bad_alg in ("md5", "sha1", "chacha20-poly1305", "bcrypt", "scrypt", "3des", "rc4"):
            with pytest.raises(fips.NotApproved):
                fips.require_approved_algorithm(bad_alg, "unit-test")

        with pytest.raises(fips.NotApproved):
            fips.security_hash("md5", b"secret")
        with pytest.raises(fips.NotApproved):
            fips.security_hash("sha1", b"secret")

        # Approved hashes and non-security checksums still work cleanly
        assert len(fips.security_hash("sha256", b"data").hexdigest()) == 64
        assert len(fips.nonsecurity_hash("md5", b"etag-bytes").hexdigest()) == 32
    finally:
        _set_fips(fips, pwhash, "0")


def test_pbkdf2_hashing_and_transparent_rehash_with_audit(env_app):
    fips = env_app["fips"]
    pwhash = env_app["pwhash"]
    db = env_app["db"]
    client = env_app["client"]

    pw = "B20-Strong-Passphrase!2026"
    legacy_bcrypt = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    _create_user(db, "b20_rehash_u", pw, "ISSO", pw_hash_override=legacy_bcrypt)

    _set_fips(fips, pwhash, "1")
    try:
        assert pwhash.target() == "pbkdf2"
        new_h = pwhash.hashpw(pw)
        assert new_h.startswith("$pbkdf2-sha256$i=600000$")
        assert pwhash.checkpw(pw, new_h) is True

        # Refuses creating new bcrypt hashes under MMIT_FIPS=1
        with pytest.raises(fips.NotApproved):
            pwhash.hashpw(pw, to="bcrypt")

        # Legacy bcrypt user signs in cleanly and is transparently re-hashed to PBKDF2-HMAC-SHA256
        r = _login(client, "b20_rehash_u", pw)
        assert r.status_code in (302, 303), r.text
        row = db.q("SELECT pw_hash FROM users WHERE username=?", ("b20_rehash_u",), one=True)
        assert row and row["pw_hash"].startswith("$pbkdf2-sha256$i=600000$")

        # Verify audit event was recorded for transparent re-hash
        aud = db.q(
            "SELECT action, event_type FROM audit WHERE action LIKE '%transparently upgraded%' ORDER BY id DESC LIMIT 1",
            one=True,
        )
        assert aud is not None, "Expected audit_log entry for transparent password re-hash"
        assert "bcrypt -> pbkdf2" in aud["action"]
    finally:
        client.get("/logout")
        _set_fips(fips, pwhash, "0")


def test_selfbackup_fips_kdf_and_legacy_fallback(env_app):
    fips = env_app["fips"]
    pwhash = env_app["pwhash"]
    sb = env_app["selfbackup"]

    payload = b"mmit-selfbackup-archive-payload-" * 200
    pp = "B20-Backup-Passphrase-2026!"

    # Legacy MMITBK1 created when MMIT_FIPS=0 and legacy cipher explicitly selected
    _set_fips(fips, pwhash, "0")
    os.environ["MMIT_BACKUP_CIPHER"] = "legacy"
    try:
        legacy_blob = sb.encrypt(payload, pp)
        assert legacy_blob.startswith(b"MMITBK1\n")
        assert sb.decrypt(legacy_blob, pp) == payload

        # Under MMIT_FIPS=1, backup creation MUST enforce PBKDF2-HMAC-SHA256 (600k) + AES-256-GCM (MMITBK2)
        _set_fips(fips, pwhash, "1")
        assert sb.cipher_mode() == "aesgcm"
        fips_blob = sb.encrypt(payload, pp)
        assert fips_blob.startswith(b"MMITBK2\n")
        assert int.from_bytes(fips_blob[8:12], "big") >= 600_000
        assert sb.decrypt(fips_blob, pp) == payload
        # Tamper detection on authenticated header
        tampered = bytearray(fips_blob)
        tampered[15] ^= 0xFF
        with pytest.raises(ValueError):
            sb.decrypt(bytes(tampered), pp)
    finally:
        os.environ.pop("MMIT_BACKUP_CIPHER", None)
        _set_fips(fips, pwhash, "0")


def test_crypto_inventory_ui_rbac_csp_and_exports(env_app):
    fips = env_app["fips"]
    pwhash = env_app["pwhash"]
    db = env_app["db"]
    client = env_app["client"]

    pw = "B20-Ui-User-Pass!2026"
    _create_user(db, "b20_isso", pw, "ISSO")
    _create_user(db, "b20_cust", pw, "Customer")

    _set_fips(fips, pwhash, "1")
    os.environ["MMIT_TLS_PROFILE"] = "fips"
    try:
        # Customer role is blocked with 403
        _login(client, "b20_cust", pw)
        assert client.get("/compliance/crypto-inventory").status_code == 403
        assert client.get("/compliance/crypto-inventory.csv").status_code == 403
        assert client.get("/compliance/crypto-inventory.json").status_code == 403
        client.get("/logout")

        # ISSO role gets 200 HTML, strict CSP, zero internal IDs
        _login(client, "b20_isso", pw)
        resp = client.get("/compliance/crypto-inventory")
        assert resp.status_code == 200
        html = resp.text
        assert "Cryptographic Algorithm Inventory" in html
        assert "PBKDF2-HMAC-SHA256" in html
        assert "AES-256-GCM" in html
        # Strict CSP checks on page main content + nonce on any base.html scripts
        body = html.split("<main", 1)[-1].split("</main>", 1)[0] if "<main" in html else html
        assert "onclick=" not in body.lower()
        assert "style=" not in body.lower()
        assert "<script" not in body.lower()
        for tag in re.findall(r"<script\b[^>]*>", html, re.I):
            if "src=" not in tag.lower():
                assert "nonce=" in tag.lower(), f"Inline script tag missing CSP nonce: {tag}"
        # No internal B-nn / E-nn / RS-nnn IDs in visible UI
        assert not re.search(r"\b(?:B|E)-\d+\b|\bRS-\d+\b", body)

        # CSV export (both .csv and ?format=csv)
        csv_resp = client.get("/compliance/crypto-inventory.csv")
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers.get("content-type", "")
        rows = list(csv.reader(io.StringIO(csv_resp.text)))
        assert rows[0] == ["Subsystem", "Algorithm", "Key/Hash Size", "Standard", "FIPS 140-3 Approved", "Runtime Status", "Module"]
        assert len(rows) >= 15
        assert client.get("/compliance/crypto-inventory?format=csv").status_code == 200

        # Formula-injection protection unit check
        assert env_app["cryptoadm"]._csv_safe("=CMD|'/C calc'!A0").startswith("'")
        assert env_app["cryptoadm"]._csv_safe("+1+1").startswith("'")
        assert env_app["cryptoadm"]._csv_safe("-1+1").startswith("'")
        assert env_app["cryptoadm"]._csv_safe("@SUM(A1)").startswith("'")

        # JSON export (both .json and ?format=json)
        js_resp = client.get("/compliance/crypto-inventory.json")
        assert js_resp.status_code == 200
        data = js_resp.json()
        assert data["runtime_switch"] is True
        assert data["tls_profile"] == "fips"
        assert data["inventory_count"] == len(data["inventory"]) >= 15
        assert client.get("/compliance/crypto-inventory?format=json").json()["inventory_count"] == data["inventory_count"]
    finally:
        client.get("/logout")
        os.environ.pop("MMIT_TLS_PROFILE", None)
        _set_fips(fips, pwhash, "0")


def test_api_v1_compliance_crypto_inventory_scope_and_schema(env_app):
    client = env_app["client"]
    db = env_app["db"]
    tenancy = env_app["tenancy"]
    cryptoadm = env_app["cryptoadm"]

    # Unauthenticated -> 401
    assert client.get("/api/v1/compliance/crypto-inventory").status_code == 401

    org = db.q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    if not org:
        db.ex("INSERT INTO orgs(name) VALUES(?)", ("B20 Test Org",))
        org = db.q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    oid = int(org["id"])

    def _oauth_token(cid: str, sec: str, scopes: str) -> str:
        db.ex("DELETE FROM api_clients WHERE client_id=?", (cid,))
        db.ex(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (oid, cid, cid, db.hashpw(sec), scopes, "b20-test", db.now()),
        )
        r = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    # Token without compliance:read -> 403
    tok_no_scope = _oauth_token("mmit_b20_assets", "sec-b20-assets-only", "assets:read")
    r_403 = client.get("/api/v1/compliance/crypto-inventory", headers={"Authorization": f"Bearer {tok_no_scope}"})
    assert r_403.status_code == 403

    # Token with compliance:read -> 200 + schema parity with COLS_CRYPTO_INVENTORY
    tok_ok = _oauth_token("mmit_b20_comp", "sec-b20-compliance-read", "compliance:read")
    r_200 = client.get("/api/v1/compliance/crypto-inventory", headers={"Authorization": f"Bearer {tok_ok}"})
    assert r_200.status_code == 200, r_200.text
    body = r_200.json()
    expected_keys = {c[0] for c in cryptoadm.COLS_CRYPTO_INVENTORY}
    assert expected_keys <= set(body.keys())
    assert isinstance(body["inventory"], list) and len(body["inventory"]) == body["inventory_count"] >= 15
    for item in body["inventory"]:
        assert {"subsystem", "algorithm", "key_size", "standard", "fips_approved", "runtime_status", "module"} <= set(item.keys())
        assert item["fips_approved"] in ("Yes", "No — disabled in FIPS mode", "Non-security")


def test_nginx_fips_and_cnsa_profiles():
    def directives(txt: str, name: str) -> list[str]:
        return [m.group(1).strip() for m in re.finditer(r"^\s*" + name + r"\s+(.+?);", txt, re.M)]

    for profile in ("fips", "cnsa"):
        path = os.path.join(ROOT, "install", "tls", f"{profile}.conf")
        assert os.path.isfile(path), f"Missing {path}"
        txt = open(path).read()
        assert txt.splitlines()[0] == f"# mmit-tls-profile: {profile}"
        protos = directives(txt, "ssl_protocols")
        assert protos == ["TLSv1.2 TLSv1.3"]
        assert "TLSv1 " not in txt and "TLSv1.0" not in txt and "TLSv1.1" not in txt and "SSLv" not in txt
        assert directives(txt, "ssl_session_tickets") == ["off"]
        assert directives(txt, "ssl_prefer_server_ciphers") == ["on"]

        ciphers_raw = directives(txt, "ssl_ciphers")[0]
        expanded = [
            line.split()[0]
            for line in subprocess.run(["openssl", "ciphers", "-v", ciphers_raw], capture_output=True, text=True, check=True).stdout.splitlines()
            if not line.startswith("TLS_")
        ]
        assert expanded
        for c in expanded:
            assert c.startswith("ECDHE-"), f"Non-ECDHE cipher in {profile}: {c}"
            assert "GCM" in c, f"Non-GCM cipher in {profile}: {c}"
            assert not re.search(r"CHACHA|CBC|RC4|3DES|MD5|-SHA$|(?<!EC)DHE", c), f"Disallowed cipher in {profile}: {c}"

        tls13 = directives(txt, "ssl_conf_command")[0]
        assert "CHACHA" not in tls13.upper()
        curves = directives(txt, "ssl_ecdh_curve")[0]
        assert not re.search(r"x25519|x448|secp256k1|ffdhe", curves, re.I)

    # CNSA must be P-384 + AES-256-GCM only
    cnsa_txt = open(os.path.join(ROOT, "install", "tls", "cnsa.conf")).read()
    assert directives(cnsa_txt, "ssl_ecdh_curve") == ["secp384r1"]
    assert directives(cnsa_txt, "ssl_conf_command") == ["Ciphersuites TLS_AES_256_GCM_SHA384"]
