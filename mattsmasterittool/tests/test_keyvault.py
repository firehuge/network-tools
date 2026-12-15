"""CR-02 / CR-03: key ring adoption of the old secrets.key, versioned ciphertext (Fernet + AES-256-GCM), rotation (resumable, audited),
purge refusal, key escrow, stable redaction key, backups without keys, restore refused without the key, and the /admin/crypto page.
Script style (own temp DB and key dir), no network."""
import os, sys, tempfile, re, io, json, tarfile, hmac, hashlib, base64
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_KEY_DIR", "MMIT_VAULT_CIPHER", "MMIT_FIPS_STRICT"): os.environ.pop(k, None)
from cryptography.fernet import Fernet
LEGACY = Fernet.generate_key(); open(D + "/secrets.key", "wb").write(LEGACY)        # an install from before CR-02
OLD_TOK = Fernet(LEGACY).encrypt(json.dumps({"p": "old-secret"}).encode()).decode()
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q, hashpw
from app import keyvault as KV, cloud, fips
from app.p4 import selfbackup as SB
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

with TestClient(app) as cl:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("kvadm", hashpw(PW), "kvadm", "kvadm@x.invalid", "Admin", 1))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("kvuser", hashpw(PW), "kvuser", "kvuser@x.invalid", "Engineer", 0))
    # ---- adoption + both formats
    ring = KV.load(); k0 = ring["primary"]
    assert ring["keys"][0]["origin"] == "secrets.key" and k0 == KV.kid_for(base64.urlsafe_b64decode(LEGACY)); ok("existing secrets.key adopted as key k0 (no up-front migration)")
    assert oct(os.stat(KV.ring_path()).st_mode & 0o777) == "0o600"; ok("keyring.json is 0600")
    assert cloud.dec(OLD_TOK) == {"p": "old-secret"}; ok("pre-CR-02 Fernet token still decrypts")
    old_redact = hmac.new(LEGACY, b"mmit-cfg-redact-v1", hashlib.sha256).digest()
    assert KV.redaction_key() == old_redact; ok("config-redaction key identical to the pre-CR-02 derivation (existing markers unchanged)")
    assert KV.write_format() == "fernet" and cloud.enc({"a": 1}).startswith("gAAAAA"); ok("non-FIPS host, auto: Fernet written (compatible with older MMIT)")
    KV.set_write_format("aesgcm"); t2 = cloud.enc({"a": 2})
    assert t2.startswith(f"mmit2:{k0}:") and cloud.dec(t2) == {"a": 2}; ok("aesgcm: versioned mmit2:<kid>: AES-256-GCM token round-trips")
    raw = KV._ub64(t2.split(":", 2)[2]); bad = t2.split(":", 2); bad = f"{bad[0]}:{bad[1]}:" + KV._b64(raw[:-1] + bytes([raw[-1] ^ 1]))
    try: KV.decrypt_bytes(bad); raise AssertionError("tampered token decrypted")
    except Exception as e: assert type(e).__name__ == "InvalidTag", e
    ok("AES-GCM tag check rejects a modified token")
    os.environ["MMIT_FIPS_STRICT"] = "1"; fips._S["t"] = 0; KV.set_write_format("fernet")
    assert KV.write_format() == "aesgcm"; ok("FIPS-strict always writes AES-256-GCM, even if the setting says fernet")
    del os.environ["MMIT_FIPS_STRICT"]; fips._S["t"] = 0; KV.set_write_format("auto")

    # ---- stored secrets, then rotation
    ex("INSERT INTO settings(k,v) VALUES('kvtest_old',?)", (OLD_TOK,)); ex("INSERT INTO settings(k,v) VALUES('kvtest_new',?)", (t2,))
    ex("INSERT INTO settings(k,v) VALUES('kvtest_embedded',?)", (json.dumps({"x": cloud.enc({"e": 1})}),))
    ex("INSERT INTO settings(k,v) VALUES('kvtest_plain','gAAAAAnot-a-token')")
    inv = KV.inventory(); assert sum(n for (f, kid), n in inv.items() if kid == k0) >= 3; ok("inventory counts secrets by key and format")
    before_audit = q("SELECT COUNT(*) n FROM audit", one=True)["n"]
    rid = KV.start("rotate", "tester"); k1 = KV.load()["primary"]
    assert k1 != k0 and {k["id"]: k["state"] for k in KV.load()["keys"]}[k0] == "retired"; ok("rotate: new primary key, old key retired (decrypt only)")
    try: KV.purge_retired("tester"); raise AssertionError("purge allowed")
    except ValueError as e: assert k0 in str(e); ok("purge refused while secrets still use the retired key")
    KV.run(rid)
    r = q("SELECT * FROM crypto_rotations WHERE id=?", (rid,), one=True); assert r["status"] == "done" and r["reencrypted"] >= 3, dict(r)
    for k in ("kvtest_old", "kvtest_new"): assert KV.token_info(q("SELECT v FROM settings WHERE k=?", (k,), one=True)["v"]) == ("fernet", k1)
    emb = json.loads(q("SELECT v FROM settings WHERE k='kvtest_embedded'", one=True)["v"])["x"]; assert KV.token_info(emb)[1] == k1 and cloud.dec(emb) == {"e": 1}
    assert q("SELECT v FROM settings WHERE k='kvtest_plain'", one=True)["v"] == "gAAAAAnot-a-token"
    assert cloud.dec(q("SELECT v FROM settings WHERE k='kvtest_old'", one=True)["v"]) == {"p": "old-secret"}; ok("rotation re-encrypted every token (incl. ones inside JSON) under the new key; non-tokens untouched")
    assert KV.redaction_key() == old_redact; ok("redaction key unchanged by rotation")
    assert KV.run(rid)["reencrypted"] == 0; ok("re-running a finished rotation is a no-op (idempotent)")
    # resume: an interrupted migration finishes on the next start
    KV.set_write_format("aesgcm"); rid2 = KV.start("migrate", "tester"); ex("UPDATE crypto_rotations SET status='interrupted' WHERE id=?", (rid2,))
    KV.resume_pending(); assert q("SELECT status FROM crypto_rotations WHERE id=?", (rid2,), one=True)["status"] == "done"
    assert KV.token_info(q("SELECT v FROM settings WHERE k='kvtest_old'", one=True)["v"]) == ("aesgcm", k1); ok("interrupted migration resumes on start; Fernet -> AES-256-GCM migration")
    assert q("SELECT COUNT(*) n FROM audit", one=True)["n"] >= before_audit; ok("audit table never rewritten by rotation")

    # ---- escrow, then a server that lacks the key
    try: KV.export_escrow("short"); raise AssertionError
    except ValueError: pass
    esc = KV.export_escrow("escrow-passphrase-0123"); assert esc.startswith(b"MMITKEY1\n") and LEGACY not in esc; ok("escrow export: passphrase >= 16, no key bytes in clear")
    try: KV.import_escrow(esc, "wrong-passphrase-000"); raise AssertionError
    except ValueError as e: assert "passphrase" in str(e)
    ok("escrow import with a wrong passphrase refused")
    arc = SB.build_archive(); t = tarfile.open(fileobj=io.BytesIO(arc)); names = t.getnames(); man = json.loads(t.extractfile("manifest.json").read())
    assert not any(n.split("/")[-1] in KV.KEY_FILES for n in names) and man["keys_included"] is False and k1 in man["key_ids"]; ok("self-backup holds no key files; manifest records the key ids")
    ha = tarfile.open(fileobj=io.BytesIO(SB.build_archive(include_keys=True))); assert "files/keyring.json" in ha.getnames(); ok("HA snapshot (token-encrypted) carries the key ring for the standby")
    D2 = tempfile.mkdtemp(); os.environ["MMIT_KEY_DIR"] = D2   # a new server: different key ring (and no old secrets.key to adopt)
    os.rename(D + "/secrets.key", D + "/secrets.key.aside")
    try:
        assert KV.load()["primary"] not in (k0, k1)
        try: SB.validate(arc, ""); raise AssertionError("validate allowed a backup it cannot decrypt")
        except ValueError as e: assert "escrow" in str(e), e
        ok("restore refused on a server without the key, pointing at the escrow")
        added = KV.import_escrow(esc, "escrow-passphrase-0123"); assert k1 in added and k0 in added
        SB.validate(arc, ""); assert cloud.dec(q("SELECT v FROM settings WHERE k='kvtest_old'", one=True)["v"]) == {"p": "old-secret"}; ok("after escrow import the backup validates and secrets decrypt")
        old_bk = io.BytesIO(); 
        with tarfile.open(fileobj=old_bk, mode="w:gz") as tt:
            ti = tarfile.TarInfo("files/secrets.key"); ti.size = len(LEGACY); tt.addfile(ti, io.BytesIO(LEGACY))
        assert KV.keys_from_backup_files({"files/secrets.key": LEGACY})[0]["key"] == LEGACY.decode(); ok("pre-CR-02 backups: their secrets.key is read as a key to merge (never written raw)")
    finally:
        del os.environ["MMIT_KEY_DIR"]; os.rename(D + "/secrets.key.aside", D + "/secrets.key")
    # purge now allowed; the legacy file goes with k0
    assert KV.purge_retired("tester") == [k0] and not os.path.exists(D + "/secrets.key"); ok("purge after rotation removes the retired key and the old secrets.key")
    assert KV.redaction_key() == old_redact; ok("redaction key survives the purge (pinned file)")

    # ---- B-20 leftovers: lab CA key files are checked on restore; the HA snapshot carries the redaction key
    other = Fernet.generate_key(); ca_tok = Fernet(other).encrypt(b"ca-key").decode(); mine = cloud.enc({"key": "x"})
    assert KV.missing_for_files({"files/certauto_ca/profile_1.key.enc": ca_tok.encode(), "files/certauto_ca/profile_2.key.enc": mine.encode(), "files/other.txt": ca_tok.encode()}) == 1
    assert KV.missing_for_files({"files/certauto_ca/profile_1.key.enc": ca_tok.encode()}, [{"key": other.decode()}]) == 0; ok("restore check covers the lab CA key files (only certauto_ca/*.enc), with or without the backup's own keys")
    ha2 = tarfile.open(fileobj=io.BytesIO(SB.build_archive(include_keys=True))); assert "files/cfgredact.key" in ha2.getnames()
    assert "files/cfgredact.key" not in tarfile.open(fileobj=io.BytesIO(SB.build_archive())).getnames(); ok("HA snapshot carries cfgredact.key; ordinary backups still do not")
    newk = os.urandom(32); KV.adopt_redaction_key(newk); assert KV.redaction_key() == newk and oct(os.stat(KV.key_dir() + "/cfgredact.key").st_mode & 0o777) == "0o600"
    from app.p4 import cfgredact; assert cfgredact._key() == newk; KV.adopt_redaction_key(old_redact); assert cfgredact._key() == old_redact; ok("standby adopts the primary's redaction key (0600, cache reset)")

    # ---- admin page
    def login(c, un):
        m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text)
        c.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=False)
    def tok(c, path="/admin/crypto"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).text) or re.search(r'csrf[-_]token" content="([^"]+)"', c.get(path).text); return {"X-CSRF-Token": m.group(1)} if m else {}
    with TestClient(app) as nu:
        login(nu, "kvuser"); assert nu.get("/admin/crypto", follow_redirects=False).status_code in (403, 303); ok("non-global-admin cannot open /admin/crypto")
    login(cl, "kvadm"); pg = cl.get("/admin/crypto"); assert pg.status_code == 200 and "Self-test" in pg.text and "AES-256-GCM (NIST test case 14)" in pg.text
    assert not any(k["key"] in pg.text for k in KV.load()["keys"]); ok("/admin/crypto renders status, self-test, keys by id only")
    h = tok(cl)
    assert cl.post("/admin/crypto/policy", data={"password": "wrong", "strict": "1", "cipher": "aesgcm"}, headers=h, follow_redirects=False).status_code == 403; ok("policy change needs password re-entry")
    r = cl.post("/admin/crypto/policy", data={"password": PW, "strict": "1", "cipher": "fernet"}, headers=h, follow_redirects=False); assert "AES-256-GCM" in r.headers.get("location", "").replace("%20", " ").replace("+", " ") or "aesgcm" in r.headers.get("location", ""); ok("strict + Fernet refused")
    r = cl.post("/admin/crypto/policy", data={"password": PW, "strict": "1", "cipher": "aesgcm"}, headers=h, follow_redirects=False); assert r.status_code in (302, 303) and fips.strict_enabled()
    js = cl.get("/admin/crypto/status.json").json(); assert js["self_test_ok"], js["self_test"]; assert js["fips"]["strict"] and any(t["name"].startswith("MD5 refused") and t["ok"] for t in js["self_test"]); ok("strict on: status.json self-test passes incl. MD5 refusal")
    assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'crypto: FIPS-strict ON%'", one=True)["n"] == 1; ok("policy change audited")
    r = cl.post("/admin/crypto/escrow/export", data={"password": PW, "passphrase": "another-escrow-pass-1", "passphrase2": "another-escrow-pass-1"}, headers=h)
    assert r.status_code == 200 and r.content.startswith(b"MMITKEY1\n"); ok("escrow export download")
    r = cl.post("/admin/crypto/rotate", data={"password": PW, "kind": "rotate", "confirm": "no"}, headers=h, follow_redirects=False); assert "ROTATE" in r.headers.get("location", ""); ok("rotate needs typed confirmation")
    cl.post("/admin/crypto/policy", data={"password": PW, "strict": "", "cipher": "auto"}, headers=h, follow_redirects=False); assert not fips.strict_enabled()
print("ALL OK")
