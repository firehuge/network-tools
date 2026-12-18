"""B-50 (CSP style-src-attr 'none', upload bounds) and B-51 (encryption-at-rest posture check).
Script style, own temp DB (removed in finally), offline, documentation addresses only."""
import asyncio, os, pathlib, re, shutil, sys, tempfile, time
D = tempfile.mkdtemp(prefix="b50b51-")
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    import app.main as M
    from app.main import app
    from app import security as sec
    from app.db import ex, hashpw, q, now
    from app.p4 import atrest, apiq, tenancy as ten

    def ok(m): print("PASS", m)
    PW = "Pw-12345678!x"

    # ---------------- B-50: CSP hardening ----------------
    csp = sec.build_csp("testnonce123")
    assert "style-src-attr 'unsafe-inline'" not in csp, csp
    assert "style-src-attr 'none'" in csp, csp
    ok("build_csp() sets style-src-attr 'none' and omits 'unsafe-inline'")

    tpl_hits = [str(p) for p in sorted(pathlib.Path(ROOT, "app", "templates").rglob("*.html"))
                if p.name != "mir_email.html" and 'style="' in p.read_text(errors="ignore")]
    assert not tpl_hits, f"Browser templates with inline style=: {tpl_hits}"
    ok("zero browser HTML templates contain inline style=\" attributes")

    py_hits = [str(p) for p in sorted(pathlib.Path(ROOT, "app").rglob("*.py"))
               if 'style="' in p.read_text(errors="ignore")]
    assert not py_hits, f"Python files with inline style=: {py_hits}"
    ok("zero Python files in app/ contain inline style=\" attributes")

    # ---------------- B-50: safe_filename & bounded read_upload_limited ----------------
    assert sec.safe_filename("../../etc/passwd") == "passwd"
    assert sec.safe_filename("..\\..\\evil.exe\x00.csv") == "evil.exe.csv"
    assert sec.safe_filename("...") == "upload"
    ok("safe_filename strips path traversal, backslashes, and control chars")

    class _Chunked:
        def __init__(self, filename, payload):
            self.filename = filename
            self._buf = payload
            self._pos = 0
            self.reads = 0
        async def read(self, n=-1):
            self.reads += 1
            if self._pos >= len(self._buf):
                return b""
            if n < 0:
                out = self._buf[self._pos:]; self._pos = len(self._buf); return out
            out = self._buf[self._pos:self._pos + n]; self._pos += len(out); return out

    big = _Chunked("big.csv", b"x" * 2048)
    try:
        asyncio.run(sec.read_upload_limited(big, max_bytes=1024, allow_ext={".csv"}))
        raise AssertionError("expected 413")
    except HTTPException as e:
        assert e.status_code == 413
    ok("read_upload_limited enforces bounded read and returns 413 on oversize")

    bad_ext = _Chunked("malware.exe", b"MZ")
    try:
        asyncio.run(sec.read_upload_limited(bad_ext, max_bytes=1024, allow_ext={".csv"}))
        raise AssertionError("expected 400")
    except HTTPException as e:
        assert e.status_code == 400
    ok("read_upload_limited returns 400 on disallowed file extension")

    # ---------------- B-51: Encryption-at-rest unit checks ----------------
    plain_db = os.path.join(D, "plain.db")
    with open(plain_db, "wb") as f:
        f.write(b"SQLite format 3\x00" + b"\x00" * 100)
    enc_db = os.path.join(D, "cipher.db")
    with open(enc_db, "wb") as f:
        f.write(b"\x9f\x12\xab\xcd" * 16)

    # 1) Plain ext4 mount -> unencrypted
    sys_plain = pathlib.Path(D) / "sys_plain"
    (sys_plain / "sda").mkdir(parents=True)
    mounts_plain = f"/dev/sda1 {D} ext4 rw,relatime 0 0\n"
    r1 = atrest.assess(plain_db, platform_name="linux", proc_mounts=mounts_plain, sys_block_root=sys_plain, cloud_attested=False)
    assert r1["status"] == "unencrypted" and not r1["db_encrypted"] and not r1["disk_encrypted"] and r1["db_format"] == "sqlite3", r1
    ok("B-51: plain SQLite on unencrypted ext4 reports unencrypted")

    # 2) dm-crypt/LUKS via slave chain (LVM on LUKS) -> encrypted
    sys_luks = pathlib.Path(D) / "sys_luks"
    (sys_luks / "dm-1" / "dm").mkdir(parents=True)
    (sys_luks / "dm-1" / "dm" / "name").write_text("vg0-data\n")
    (sys_luks / "dm-1" / "dm" / "uuid").write_text("LVM-abc123\n")
    (sys_luks / "dm-1" / "slaves" / "dm-0").mkdir(parents=True)
    (sys_luks / "dm-0" / "dm").mkdir(parents=True)
    (sys_luks / "dm-0" / "dm" / "uuid").write_text("CRYPT-LUKS2-deadbeef\n")
    mounts_luks = f"/dev/mapper/vg0-data {D} ext4 rw,relatime 0 0\n"
    r2 = atrest.assess(plain_db, platform_name="linux", proc_mounts=mounts_luks, sys_block_root=sys_luks, cloud_attested=False)
    assert r2["status"] == "encrypted" and r2["disk_encrypted"] and r2["mechanism"] == "dm-crypt/LUKS", r2
    ok("B-51: dm-crypt/LUKS detected through LVM slave chain")

    # 3) eCryptfs, fscrypt, ZFS encrypted
    r3 = atrest.assess(plain_db, platform_name="linux", proc_mounts=f"/data {D} ecryptfs rw 0 0\n", sys_block_root=sys_plain, cloud_attested=False)
    assert r3["status"] == "encrypted" and r3["mechanism"] == "ecryptfs", r3
    r4 = atrest.assess(plain_db, platform_name="linux", proc_mounts=f"/dev/sda1 {D} ext4 rw,inlinecrypt 0 0\n", sys_block_root=sys_plain, cloud_attested=False)
    assert r4["status"] == "encrypted" and r4["mechanism"] == "fscrypt", r4
    r5 = atrest.assess(plain_db, platform_name="linux", proc_mounts=f"tank/data {D} zfs rw 0 0\n", sys_block_root=sys_plain, zfs_props={"tank/data": "aes-256-gcm"}, cloud_attested=False)
    assert r5["status"] == "encrypted" and r5["mechanism"] == "zfs", r5
    ok("B-51: eCryptfs, fscrypt, and ZFS encryption all detected")

    # 4) SQLCipher / encrypted DB header
    r6 = atrest.assess(enc_db, platform_name="linux", proc_mounts=mounts_plain, sys_block_root=sys_plain, cloud_attested=False)
    assert r6["status"] == "encrypted" and r6["db_encrypted"] and r6["db_format"] == "sqlcipher_or_encrypted", r6
    ok("B-51: encrypted SQLite/SQLCipher database header detected")

    # 5) Cloud-attested
    r7 = atrest.assess(plain_db, platform_name="linux", proc_mounts=mounts_plain, sys_block_root=sys_plain, cloud_attested=True, cloud_note="EBS gp3 KMS encrypted")
    assert r7["status"] == "attested" and r7["cloud_attested"] and "KMS" in r7["cloud_note"], r7
    ok("B-51: cloud volume attestation reports attested")

    # 6) Non-Linux graceful fallback
    r8 = atrest.assess(plain_db, platform_name="Darwin", cloud_attested=False)
    assert r8["status"] == "unverified" and r8["mechanism"] == "non_linux", r8
    r9 = atrest.assess(plain_db, platform_name="Windows", cloud_attested=True, cloud_note="BitLocker")
    assert r9["status"] == "attested" and r9["mechanism"] == "non_linux", r9
    ok("B-51: non-Linux hosts degrade gracefully")

    # ---------------- Live app checks (CSP header, bounded upload routes, UI, API) ----------------
    def login(cl, un):
        t = cl.get("/login").text
        m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def csrf(cl):
        return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)

    with TestClient(app) as plat, TestClient(app) as api:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
           ("padm", hashpw(PW), "Admin", "padm@example.org", "Admin,ISSO", 1))
        O = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now()))
        login(plat, "padm")

        # Live CSP header check
        resp = plat.get("/settings/security")
        assert resp.status_code == 200
        hdr_csp = resp.headers.get("content-security-policy", "")
        assert "style-src-attr 'none'" in hdr_csp and "style-src-attr 'unsafe-inline'" not in hdr_csp, hdr_csp
        assert "Encryption at rest" in resp.text
        ok("live HTTP response enforces style-src-attr 'none' and renders Encryption at rest card")

        # Save cloud attestation via UI
        r = plat.post("/settings/security/at-rest",
                      data={"csrf_token": csrf(plat), "cloud_attested": "1", "cloud_note": "Encrypted cloud volume (KMS)"},
                      follow_redirects=False)
        assert r.status_code == 303
        assert "Encrypted cloud volume (KMS)" in plat.get("/settings/security").text
        ok("platform admin can save encryption-at-rest cloud attestation")

        # Newly bounded upload routes reject disallowed extension with 400
        tok = csrf(plat)
        for path in (
            "/assets/lifecycle/edge/cisa-list",
            "/cmmc/catalog",
            "/dfars/fedramp/import",
            "/export-control/csl/import",
            "/settings/password-policy/blocklist",
            "/supply-chain/prohibited/import",
            "/supply-chain/taa/import",
        ):
            r = plat.post(path, data={"csrf_token": tok}, files={"file": ("bad.exe", b"MZ1234", "application/octet-stream")}, follow_redirects=False)
            assert r.status_code == 400, (path, r.status_code, r.text[:200])
        ok("all newly bounded upload routes reject disallowed .exe with 400")

        # Oversize upload rejected with 413 on newly bounded route (taa_import limit = 1_000_000)
        r = plat.post("/supply-chain/taa/import", data={"csrf_token": tok},
                      files={"file": ("huge.txt", b"A" * 1_000_005, "text/plain")}, follow_redirects=False)
        assert r.status_code == 413, (r.status_code, r.text[:200])
        ok("newly bounded upload route rejects oversize payload with 413")

        # API /api/v1/security/encryption-at-rest
        cid = "mmit_b51"
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
           (O, "b51", cid, hashpw("sec-b51"), " ".join(sorted(ten.SCOPES)), "padm", now()))
        def mktok(scopes, idx):
            t = apiq.PAT_PREFIX + f"b51-test-{idx:04d}-not-a-secret"
            ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
               (apiq._hash(t), cid, O, scopes, time.time() + 3600, "t", now(), None))
            return t
        t_ok = mktok("compliance:read", 1)
        t_no = mktok("tickets:read", 2)
        assert api.get("/api/v1/security/encryption-at-rest").status_code == 401
        assert api.get("/api/v1/security/encryption-at-rest", headers={"Authorization": "Bearer " + t_no}).status_code == 403
        r = api.get("/api/v1/security/encryption-at-rest", headers={"Authorization": "Bearer " + t_ok})
        assert r.status_code == 200, r.text
        body = r.json()
        assert set(body) <= {c[0] for c in atrest.COLS_ATREST}, body
        assert "mount_point" not in body and "fstype" not in body and D not in r.text
        assert body["cloud_attested"] is True and body["cloud_note"] == "Encrypted cloud volume (KMS)"
        ok("GET /api/v1/security/encryption-at-rest enforces compliance:read and allow-lists fields with zero host path leakage")

    print("ALL B-50 B-51 HARDENING TESTS PASS")
finally:
    shutil.rmtree(D, ignore_errors=True)
