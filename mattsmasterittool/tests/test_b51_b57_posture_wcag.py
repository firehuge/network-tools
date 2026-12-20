"""B-51 host disk-encryption / SQLCipher at-rest posture on the crypto inventory, and B-57 WCAG/UX polish
(prefers-reduced-motion, semantic autocomplete tokens, alphabetical static option lists).

Own isolated temp DB, RFC 5737 addresses only, zero network calls, full temp-dir cleanup."""
from __future__ import annotations

import csv
import io
import os
import re
import shutil
import sqlite3
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

TEMPLATES = os.path.join(ROOT, "app", "templates")


@pytest.fixture(scope="module")
def env_app():
    tmpdir = tempfile.mkdtemp(prefix="mmit-b51b57-")
    keys = ("ITOPS_DB", "DATA_DIR", "ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "MMIT_DB_ENGINE")
    old_env = {k: os.environ.get(k) for k in keys}
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "t.db")
    os.environ["DATA_DIR"] = tmpdir
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"
    os.environ.pop("MMIT_DB_ENGINE", None)

    from fastapi.testclient import TestClient
    from app.main import app
    from app import db, atrest_posture

    with TestClient(app) as client:
        yield {"tmpdir": tmpdir, "client": client, "db": db, "probe": atrest_posture}

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    shutil.rmtree(tmpdir, ignore_errors=True)


def _login(client, username, password):
    r = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r.text)
    return client.post("/login", data={"username": username, "password": password, "csrf_token": m.group(1) if m else ""}, follow_redirects=False)


def _admin(env_app):
    db = env_app["db"]
    db.ex("DELETE FROM users WHERE username=?", ("b51admin",))
    db.ex("INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw) "
          "VALUES(?,?,?,?,'Admin','local',1,0)", ("b51admin", db.hashpw("B51-Admin-Pass-2026!"), "b51admin", "b51admin@example.invalid"))
    r = _login(env_app["client"], "b51admin", "B51-Admin-Pass-2026!")
    assert r.status_code in (302, 303), r.status_code


# ------------------------------------------------------------------ B-51 host volume fixtures

MOUNTINFO = (
    "22 1 259:1 / /proc rw - proc proc rw\n"
    "25 1 {mm} / / rw,relatime - {fstype} {src} rw,relatime\n"
    "30 25 {mm} /data /srv/mmit rw,relatime - {fstype} {src} rw,relatime\n"
)


def _sysfs(tmp, *, dev="dm-0", uuid=None, lvm_on_top=False, mm="253:0"):
    """Build a fake /sys tree. mm -> dev. With lvm_on_top, the mounted device is an LVM dm whose slave is the LUKS dm."""
    sysr = os.path.join(tmp, "sys")
    os.makedirs(os.path.join(sysr, "dev", "block"), exist_ok=True)
    if lvm_on_top:
        luks = os.path.join(sysr, "block", "dm-1")
        os.makedirs(os.path.join(luks, "dm"), exist_ok=True)
        with open(os.path.join(luks, "dm", "uuid"), "w") as f:
            f.write(uuid + "\n")
        top = os.path.join(sysr, "block", "dm-0")
        os.makedirs(os.path.join(top, "dm"), exist_ok=True)
        with open(os.path.join(top, "dm", "uuid"), "w") as f:
            f.write("LVM-abcdef\n")
        os.makedirs(os.path.join(top, "slaves"), exist_ok=True)
        os.symlink(luks, os.path.join(top, "slaves", "dm-1"))
        os.symlink(top, os.path.join(sysr, "dev", "block", mm))
    else:
        d = os.path.join(sysr, "block", dev)
        os.makedirs(d, exist_ok=True)
        if uuid is not None:
            os.makedirs(os.path.join(d, "dm"), exist_ok=True)
            with open(os.path.join(d, "dm", "uuid"), "w") as f:
                f.write(uuid + "\n")
        os.symlink(d, os.path.join(sysr, "dev", "block", mm))
    return sysr


def test_host_volume_luks2_detected(env_app, tmp_path):
    p = env_app["probe"]
    sysr = _sysfs(str(tmp_path), uuid="CRYPT-LUKS2-0123456789abcdef-cryptroot")
    r = p.host_volume_posture("/srv/mmit/data", platform_name="linux", sys_root=sysr, crypttab=os.path.join(str(tmp_path), "none"),
                              mountinfo=MOUNTINFO.format(mm="253:0", fstype="ext4", src="/dev/mapper/cryptroot"))
    assert r["status"] == "luks2" and r["encrypted"] is True and r["dm_type"] == "luks2"
    assert r["mountpoint"] == "/srv/mmit" and r["fstype"] == "ext4"
    blob = repr(r)
    assert "dm-0" not in blob and "cryptroot" not in blob and "0123456789abcdef" not in blob


def test_host_volume_luks1_and_plain_dm_crypt_and_lvm_stack(env_app, tmp_path):
    p = env_app["probe"]
    mi = MOUNTINFO.format(mm="253:0", fstype="xfs", src="/dev/mapper/x")
    sysr = _sysfs(str(tmp_path / "a"), uuid="CRYPT-LUKS1-aaaa-name")
    assert p.host_volume_posture("/srv/mmit", platform_name="linux", sys_root=sysr, mountinfo=mi)["status"] == "luks1"
    sysr = _sysfs(str(tmp_path / "b"), uuid="CRYPT-PLAIN-plainvol")
    assert p.host_volume_posture("/srv/mmit", platform_name="linux", sys_root=sysr, mountinfo=mi)["status"] == "dm-crypt"
    sysr = _sysfs(str(tmp_path / "c"), uuid="CRYPT-LUKS2-bbbb-name", lvm_on_top=True)
    r = p.host_volume_posture("/srv/mmit", platform_name="linux", sys_root=sysr, mountinfo=mi)
    assert r["status"] == "luks2" and r["encrypted"] is True


def test_host_volume_plain_ext4_not_detected_and_crypttab(env_app, tmp_path):
    p = env_app["probe"]
    sysr = _sysfs(str(tmp_path), dev="vda1", uuid=None, mm="253:1")
    ct = tmp_path / "crypttab"
    ct.write_text("# none\n")
    r = p.host_volume_posture("/srv/mmit", platform_name="linux", sys_root=sysr, crypttab=str(ct),
                              mountinfo=MOUNTINFO.format(mm="253:1", fstype="ext4", src="/dev/vda1"))
    assert r["status"] == "not_detected" and r["encrypted"] is False
    assert r["crypttab_present"] is True
    assert "vda1" not in repr(r)
    # /proc/mounts fallback (no major:minor) with overlayfs
    r2 = p.host_volume_posture("/srv/mmit", platform_name="linux", sys_root=sysr,
                               mountinfo="", proc_mounts="overlay / overlay rw 0 0\n")
    assert r2["status"] == "not_detected" and r2["fstype"] == "overlay"


def test_host_volume_missing_sysfs_and_non_linux_unknown(env_app, tmp_path):
    p = env_app["probe"]
    mi = MOUNTINFO.format(mm="253:0", fstype="ext4", src="/dev/mapper/cryptroot")
    r = p.host_volume_posture("/srv/mmit", platform_name="linux", sys_root=str(tmp_path / "no-sys"), mountinfo=mi)
    assert r["status"] == "unknown" and r["encrypted"] is None
    r = p.host_volume_posture("/srv/mmit", platform_name="windows", mountinfo=mi)
    assert r["status"] == "unknown" and r["encrypted"] is None
    r = p.host_volume_posture("/srv/mmit", platform_name="linux", mountinfo="", proc_mounts="")
    assert r["status"] == "unknown"


def test_host_volume_live_probe_never_raises(env_app):
    r = env_app["probe"].host_volume_posture()
    assert r["status"] in env_app["probe"].HOST_STATUSES
    assert set(r) == {"status", "encrypted", "mountpoint", "fstype", "dm_type", "crypttab_present", "detail"}


# ------------------------------------------------------------------ B-51 SQLCipher probe

class _FakeCipherConn:
    def __init__(self, version):
        self.version = version

    def execute(self, sql):
        assert sql == "PRAGMA cipher_version"
        outer = self

        class _Cur:
            def fetchone(self_inner):
                return (outer.version,)
        return _Cur()


def test_sqlcipher_probe_standard_sqlite(env_app):
    p = env_app["probe"]
    c = sqlite3.connect(":memory:")
    try:
        r = p.database_posture(c)
    finally:
        c.close()
    assert r == {"sqlcipher_active": False, "cipher_version": None, "engine": "sqlite3"}
    live = p.database_posture()
    assert live["sqlcipher_active"] is False and live["engine"] == "sqlite3"


def test_sqlcipher_probe_mocked_sqlcipher_and_errors(env_app):
    p = env_app["probe"]
    r = p.database_posture(_FakeCipherConn("4.6.1 community"))
    assert r == {"sqlcipher_active": True, "cipher_version": "4.6.1 community", "engine": "sqlcipher"}

    class _Broken:
        def execute(self, sql):
            raise sqlite3.OperationalError("no such pragma")
    assert p.database_posture(_Broken())["sqlcipher_active"] is False


def test_at_rest_posture_three_layers(env_app):
    ar = env_app["probe"].at_rest_posture()
    assert {"field_secrets", "database", "host_volume", "layers_encrypted", "layers_total", "summary"} <= set(ar)
    assert ar["field_secrets"]["encrypted"] is True
    assert ar["field_secrets"]["vault_format"] in ("aesgcm", "fernet")
    assert ar["layers_total"] == 3 and 0 <= ar["layers_encrypted"] <= 3
    rows = env_app["probe"].inventory_rows(ar)
    assert len(rows) == 3
    for row in rows:
        assert row["fips_approved"] in ("Yes", "No — disabled in FIPS mode", "Non-security")


# ------------------------------------------------------------------ B-51 surfacing

def _assert_csp(resp):
    csp = resp.headers.get("content-security-policy", "")
    assert "script-src" in csp
    html = resp.text
    assert not re.search(r"\sstyle\s*=", html, re.I)
    for tag in re.findall(r"<script\b[^>]*>", html, re.I):
        if "src=" not in tag.lower():
            assert "nonce=" in tag.lower()
    for th in re.findall(r"<th\b[^>]*>", html):
        assert 'scope="col"' in th or 'scope="row"' in th, th


def test_crypto_inventory_ui_exports_and_api(env_app):
    client = env_app["client"]
    db = env_app["db"]
    _admin(env_app)
    try:
        r = client.get("/compliance/crypto-inventory")
        assert r.status_code == 200
        _assert_csp(r)
        body = re.sub(r"<script\b.*?</script>", "", r.text, flags=re.S | re.I)
        body = re.sub(r"<style\b.*?</style>", "", body, flags=re.S | re.I)
        assert not re.search(r"\b(?:B|E)-\d+\b|\bRS-\d+\b", body)
        assert "Encryption at Rest" in r.text
        assert "Host volume (dm-crypt / LUKS)" in r.text and "Database file (SQLCipher)" in r.text

        js = client.get("/compliance/crypto-inventory.json")
        assert js.status_code == 200
        data = js.json()
        ar = data["at_rest_posture"]
        assert {"field_secrets", "database", "host_volume"} <= set(ar)
        assert set(ar["database"]) == {"sqlcipher_active", "cipher_version", "engine"}
        assert ar["host_volume"]["status"] in env_app["probe"].HOST_STATUSES
        assert data["inventory_count"] == len(data["inventory"])
        assert sum(1 for row in data["inventory"] if row["subsystem"].startswith("At rest: ")) == 3
        assert client.get("/compliance/crypto-inventory?format=json").json()["at_rest_posture"] == ar

        for url in ("/compliance/crypto-inventory.csv", "/compliance/crypto-inventory?format=csv"):
            c = client.get(url)
            assert c.status_code == 200 and "text/csv" in c.headers.get("content-type", "")
            rows = list(csv.reader(io.StringIO(c.text)))
            assert rows[0][0] == "Subsystem"
            flat = [cell for row in rows for cell in row]
            assert "At-rest posture" in flat and "Host volume (dm-crypt / LUKS)" in flat
            assert any(cell.startswith("At rest: ") for cell in flat)

        org = db.q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
        if not org:
            db.ex("INSERT INTO orgs(name) VALUES(?)", ("B51 Test Org",))
            org = db.q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
        cid, sec = "mmit_b51_comp", "sec-b51-compliance-read"
        db.ex("DELETE FROM api_clients WHERE client_id=?", (cid,))
        db.ex("INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
              (int(org["id"]), cid, cid, db.hashpw(sec), "compliance:read", "b51-test", db.now()))
        tok = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
        assert tok.status_code == 200, tok.text
        api = client.get("/api/v1/compliance/crypto-inventory", headers={"Authorization": "Bearer " + tok.json()["access_token"]})
        assert api.status_code == 200, api.text
        assert api.headers.get("x-api-version") == "1"
        assert api.headers.get("x-request-id")
        aj = api.json()
        assert "at_rest_posture" in aj
        for k in ("runtime_switch", "fips_mode", "inventory", "inventory_count", "self_test"):
            assert k in aj
        assert client.get("/api/v1/compliance/crypto-inventory").status_code == 401
    finally:
        client.get("/logout")


def test_encryption_at_rest_doc():
    path = os.path.join(ROOT, "docs", "ENCRYPTION-AT-REST.md")
    assert os.path.isfile(path)
    text = open(path, encoding="utf-8").read()
    for needle in ("Layer 1", "Layer 2", "Layer 3", "keyvault", "MMITBK2", "LUKS", "Ubuntu 24.04", "Rocky Linux 9",
                   "TPM2", "Clevis", "lsblk -f", "PRAGMA cipher_version", "LoadCredential=",
                   "/compliance/crypto-inventory", "/api/v1/compliance/crypto-inventory", "SC-28", "FIPS 140-3", "FedRAMP"):
        assert needle in text, needle
    assert not re.search(r"\b(?:B|E)-\d+\b", text)


def test_testing_matrix_row():
    text = open(os.path.join(ROOT, "docs", "TESTING-MATRIX.md"), encoding="utf-8").read()
    rows = [l for l in text.splitlines() if "At-Rest Posture" in l and "Reduced Motion" in l]
    assert rows and "Simulated / automated tests" in rows[0]


# ------------------------------------------------------------------ B-57

def test_prefers_reduced_motion_in_served_stylesheet(env_app):
    r = env_app["client"].get("/static/mmit.css")
    assert r.status_code == 200
    m = re.search(r"@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{(.*)\n\}", r.text, re.S)
    assert m, "missing prefers-reduced-motion rule"
    block = m.group(1)
    assert "animation" in block and "transition" in block and "scroll-behavior" in block


def _inputs(name):
    return re.findall(r"<input\b[^>]*>", open(os.path.join(TEMPLATES, name), encoding="utf-8").read())


@pytest.mark.parametrize("template,needle,token", [
    ("login.html", 'name="username"', "username"),
    ("login.html", 'name="password"', "current-password"),
    ("login_mfa.html", 'name="code"', "one-time-code"),
    ("lock.html", 'name="password"', "current-password"),
    ("lock.html", 'name="code"', "one-time-code"),
    ("mfa.html", 'name="password"', "current-password"),
    ("mfa.html", 'name="code"', "one-time-code"),
    ("me_password.html", 'name="password"', "new-password"),
    ("me_password.html", 'name="confirm"', "new-password"),
    ("pw_public.html", 'name="username"', "username"),
    ("pw_public.html", 'name="password"', "new-password"),
    ("first_admin.html", 'name="username"', "username"),
    ("first_admin.html", 'name="email"', "email"),
    ("first_admin.html", 'name="password"', "new-password"),
    ("setup_customer.html", 'name="username"', "username"),
    ("setup_customer.html", 'name="password"', "new-password"),
    ("users_admin.html", 'placeholder="username"', "username"),
    ("users_admin.html", 'placeholder="email"', "email"),
    ("user_admin_detail.html", 'name="email"', "email"),
    ("settings.html", 'id="u-password"', "new-password"),
    ("webauthn_keys.html", 'id="wa-password"', "current-password"),
])
def test_semantic_autocomplete_tokens(template, needle, token):
    hits = [i for i in _inputs(template) if needle in i and 'type="hidden"' not in i]
    assert hits, (template, needle)
    for i in hits:
        assert f'autocomplete="{token}"' in i, (template, i)


SORTED_LISTS = [
    ("cloud.html", "provider"),
    ("cfg_destinations.html", "kind"),
]


@pytest.mark.parametrize("template,name", SORTED_LISTS)
def test_static_reference_option_lists_alphabetical(template, name):
    text = open(os.path.join(TEMPLATES, template), encoding="utf-8").read()
    m = re.search(r'<select\b[^>]*name="' + re.escape(name) + r'"[^>]*>(.*?)</select>', text, re.S)
    assert m, (template, name)
    labels = [re.sub(r"<[^>]+>", "", o).strip().casefold() for o in re.findall(r"<option\b[^>]*>(.*?)</option>", m.group(1), re.S)]
    assert len(labels) >= 3
    assert labels == sorted(labels), (template, labels)
