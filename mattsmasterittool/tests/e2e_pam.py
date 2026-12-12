"""PAM e2e: policy, checkout (reason/ticket/exclusive), reveal (holder-only, audited, no-store), check-in + rotate-after-use, generated rotation +
history, Admin key download audited, expiry tick + rotation reminder. Usage: tests/e2e_pam.py BASE (MMIT_PWFILE, E2E_DB; ITOPS_P4_SECONDS short)."""
import os, re, sys, time, sqlite3, datetime as dt, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; tag = f"pam{int(time.time())}"
SECRET = f"S3cret-{tag}!"
r = c.post("/vault", data={"name": f"root-{tag}", "kind": "account", "username": "root", "secret": SECRET, "note": "e2e"}); assert r.status_code == 200, r.text[:300]
cid = db.execute("SELECT id FROM vault_creds WHERE name=?", (f"root-{tag}",)).fetchone()[0]
key = c.post("/vault", data={"name": f"key-{tag}", "kind": "ssh_key", "username": "svc", "secret": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"})
kid = db.execute("SELECT id FROM vault_creds WHERE name=?", (f"key-{tag}",)).fetchone()[0]
h = c.get("/pam").text; assert f"root-{tag}" in h and SECRET not in h; ok("PAM page lists vault creds, no secrets")
c.post(f"/pam/{cid}/policy", data={"rotate_days": "30", "checkout_required": "1", "max_checkout_min": "15", "rotate_on_checkin": "1"})
row = db.execute("SELECT * FROM vault_creds WHERE id=?", (cid,)).fetchone(); assert row["rotate_days"] == 30 and row["checkout_required"] == 1 and row["max_checkout_min"] == 15; ok("policy saved")
assert "reason is required" in c.post(f"/pam/{cid}/checkout", data={"reason": "", "ticket_id": ""}).text; ok("reason required")
assert "requires a valid ticket" in c.post(f"/pam/{cid}/checkout", data={"reason": "patching db01", "ticket_id": "999999"}).text; ok("ticket required")
tid = db.execute("SELECT id FROM tickets ORDER BY id DESC LIMIT 1").fetchone()[0]
r = c.post(f"/pam/{cid}/checkout", data={"reason": "patching db01", "ticket_id": str(tid), "minutes": "500"}); assert "Checked out for 15 minutes" in r.text, r.text[:400]
co = db.execute("SELECT * FROM pam_checkouts WHERE cred_id=? AND status='Active'", (cid,)).fetchone(); ok("checkout capped at policy max (15 min)")
assert db.execute("SELECT 1 FROM ticket_notes WHERE ticket_id=? AND note LIKE ?", (tid, f"%root-{tag}%")).fetchone(); ok("system note on ticket")
assert "Already checked out" in c.post(f"/pam/{cid}/checkout", data={"reason": "second try", "ticket_id": str(tid)}).text; ok("exclusive lock")
assert SECRET not in c.get(f"/pam/checkout/{co['id']}").text; r = c.post(f"/pam/checkout/{co['id']}/reveal")
assert SECRET in r.text and r.headers.get("cache-control") == "no-store"; ok("holder reveal shows secret with no-store")
assert db.execute("SELECT reveals FROM pam_checkouts WHERE id=?", (co["id"],)).fetchone()[0] == 1 and db.execute("SELECT 1 FROM audit WHERE action LIKE ?", (f"PAM: REVEALED secret of 'root-{tag}'%",)).fetchone(); ok("reveal counted + audited")
r = c.post(f"/pam/checkout/{co['id']}/checkin"); assert "rotation now due" in r.text; ok("check-in flags rotation after use")
assert db.execute("SELECT rotation_due FROM vault_creds WHERE id=?", (cid,)).fetchone()[0]; assert db.execute("SELECT status FROM pam_checkouts WHERE id=?", (co["id"],)).fetchone()[0] == "Returned"
# someone else's checkout: admin can't reveal, can force check-in
oid = db.execute("INSERT INTO pam_checkouts(cred_id,who,reason,out_ts,due_ts) VALUES(?,?,?,?,?)", (cid, "bob" + tag, "x", "2026-01-01 00:00:00", "2099-01-01 00:00:00")).lastrowid; db.commit()
assert c.post(f"/pam/checkout/{oid}/reveal").status_code == 403; ok("non-holder (even Admin) cannot reveal")
assert "Checked in" in c.post(f"/pam/checkout/{oid}/checkin").text and db.execute("SELECT status FROM pam_checkouts WHERE id=?", (oid,)).fetchone()[0] == "Forced"; ok("forced check-in")
old = db.execute("SELECT secret_enc FROM vault_creds WHERE id=?", (cid,)).fetchone()[0]
r = c.post(f"/pam/{cid}/rotate", data={"generate": "1", "length": "20"}); m = re.search(r'<pre class="log" id="secret">([^<]+)</pre>', r.text); assert m and len(m.group(1)) == 20 and r.headers.get("cache-control") == "no-store"
row = db.execute("SELECT * FROM vault_creds WHERE id=?", (cid,)).fetchone(); assert row["secret_enc"] != old and row["rotation_due"] is None and row["last_rotated"]
assert db.execute("SELECT 1 FROM pam_history WHERE cred_id=? AND secret_enc=?", (cid, old)).fetchone(); ok("generated rotation shown once, old secret kept encrypted in history")
assert SECRET not in open(DB, "rb").read().decode("latin1"); ok("no plaintext secret in DB")
r = c.get(f"/pam/{kid}/key"); assert "BEGIN OPENSSH" in r.text and "attachment" in r.headers.get("content-disposition", "") and db.execute("SELECT 1 FROM audit WHERE action LIKE ?", (f"PAM: DOWNLOADED private key 'key-{tag}'%",)).fetchone(); ok("Admin key download audited")
assert c.get(f"/pam/{cid}/key").status_code == 404; ok("key download only for ssh_key")
# expiry + rotation reminder via tick
xid = db.execute("INSERT INTO pam_checkouts(cred_id,who,reason,out_ts,due_ts) VALUES(?,?,?,?,?)", (cid, "carol" + tag, "x", "2026-01-01 00:00:00", "2026-01-01 00:10:00")).lastrowid
db.execute("UPDATE vault_creds SET last_rotated='2020-01-01 00:00:00', last_reminded=NULL WHERE id=?", (cid,)); db.commit()
for _ in range(20):
    time.sleep(1)
    if db.execute("SELECT status FROM pam_checkouts WHERE id=?", (xid,)).fetchone()[0] == "Expired" and db.execute("SELECT last_reminded FROM vault_creds WHERE id=?", (cid,)).fetchone()[0]: break
assert db.execute("SELECT status FROM pam_checkouts WHERE id=?", (xid,)).fetchone()[0] == "Expired"; ok("overdue checkout auto-expired by tick")
assert db.execute("SELECT last_reminded FROM vault_creds WHERE id=?", (cid,)).fetchone()[0]; assert "overdue" in c.get("/pam").text; ok("rotation-overdue reminder + badge")
a = c.get("/pam/audit").text; assert f"root-{tag}" in a and "replaced via vault" in a or "rotated" in a; ok("PAM audit page")
c.post("/vault", data={"name": f"root-{tag}", "kind": "account", "username": "root", "secret": "another-" + tag, "note": ""})
assert db.execute("SELECT COUNT(*) FROM pam_history WHERE cred_id=?", (cid,)).fetchone()[0] >= 2; ok("vault edit also keeps history")
print("ALL PAM PASS")
