"""B-24 OCR evidence end to end against the running server (real background worker and scheduler tick): upload a screenshot to a control, text read and hashed, search, preview,
the suggested sign-off note and the e-signed sign-off, an engine that appears later, tenancy and RBAC, CSRF. A scripted Tesseract stand-in keeps it deterministic.
Usage: tests/e2e_ocr.py BASE (uses E2E_DB for fixture rows)"""
import os, re, sys, time, zlib, struct, sqlite3, tempfile, hashlib, datetime as dt, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=False, timeout=60); r = s.post("/login", data={"username": n, "password": p}, follow_redirects=True); assert "Sign out" in r.text, n; return s
def tok(s): return re.search(r'name="csrf-token" content="([^"]+)"', s.get("/about", follow_redirects=True).text).group(1)
def post(s, url, data=None, files=None): return s.post(url, data=dict(data or {}, csrf_token=tok(s)), files=files)
c = S("admin", pw); db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P = "Ocr-e2e-Pass-1"; TODAY = dt.date.today().isoformat(); sha = lambda b: hashlib.sha256(b).hexdigest()
def png(w=40, h=20):
    raw = b"".join(b"\x00" + b"\xff\xff\xff" * w for _ in range(h)); ch = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b"")
T = tempfile.mkdtemp(prefix="e2e-ocr-"); FAKE = T + "/fake-tess"; TXT = T + "/fake.txt"
open(FAKE, "w").write("""#!/bin/sh
if [ "$1" = "--version" ]; then echo "tesseract 9.9.9-e2e"; exit 0; fi
if [ "$1" = "--list-langs" ]; then echo "List of available languages (1):"; echo eng; exit 0; fi
printf 'level\\tpage_num\\tblock_num\\tpar_num\\tline_num\\tword_num\\tleft\\ttop\\twidth\\theight\\tconf\\ttext\\n'
ln=0
while IFS= read -r line; do ln=$((ln+1)); w=0
  for t in $line; do w=$((w+1)); printf '5\\t1\\t1\\t1\\t%d\\t%d\\t0\\t0\\t1\\t1\\t92.0\\t%s\\n' $ln $w "$t"; done
done < """ + TXT + "\n"); os.chmod(FAKE, 0o755); open(TXT, "w").write(f"Backup restore test completed {TODAY}\nHost ocr-e2e-host 192.0.2.77 restore verified\n")
for n, g in (("oc_isso", "ISSO"), ("oc_isso2", "ISSO"), ("oc_aud", "Auditor"), ("oc_issob", "ISSO")):
    db.execute("DELETE FROM users WHERE username=?", (n,)); db.commit(); c.post("/users/save", data={"username": n, "password": P, "name": n.upper(), "email": f"{n}@e2e.local", "groups": g})
for nm in ("OCR Cust A", "OCR Cust B"):
    if not db.execute("SELECT 1 FROM orgs WHERE name=?", (nm,)).fetchone(): c.post("/orgs/new", data={"name": nm})
OA, OB = (db.execute("SELECT id FROM orgs WHERE name=?", (n,)).fetchone()[0] for n in ("OCR Cust A", "OCR Cust B"))
db.execute("DELETE FROM org_members WHERE username LIKE 'oc_%'"); db.commit()
for u_, o, r_ in (("oc_isso", OA, "isso"), ("oc_isso2", OA, "isso"), ("oc_aud", OA, "auditor"), ("oc_issob", OB, "isso")): c.post(f"/orgs/{o}/member", data={"username": u_, "role": r_})
db.execute("DELETE FROM assets WHERE name='ocr-e2e-host'"); aid = db.execute("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES('ocr-e2e-host','Server','Rocky',?,'192.0.2.77')", (OA,)).lastrowid
rid = db.execute("INSERT INTO linux_evid_results(asset_id,job_id,rule,plan_id,bucket,verdict,reason,ctrl_ids,title,severity,ts,domain) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                 (aid, 0, "backup-restore-test", "CAPTURE", "manual", "review", "restore evidence needed", '["backup-restore-test"]', "Backup restore test", "Medium", dt.datetime.now().isoformat(" ", "seconds"), "linux")).lastrowid; db.commit()
i1, i2, au, ib = S("oc_isso", P), S("oc_isso2", P), S("oc_aud", P), S("oc_issob", P)
def wait(sql, args=(), n=40):
    for _ in range(n * 2):
        r = db.execute(sql, args).fetchone()
        if r: return r
        time.sleep(0.5)
    raise AssertionError("timed out: " + sql)

st = i1.get("/ocr/status.json"); assert st.status_code == 200 and "engine" in st.json(); ok("engine status is readable (JSON)")
_r = c.post("/ocr/settings", data={"csrf_token": "bad", "ocr_enabled": "on", "ocr_tesseract_path": FAKE}, headers={"X-CSRF-Token": "bad"}); assert _r.status_code == 403; ok("a settings POST with a bad CSRF token is refused")
r = post(c, "/ocr/settings", {"ocr_enabled": "on", "ocr_tesseract_path": T + "/not-yet", "ocr_lang": "eng"}); assert "not" in r.headers["location"]; ok("a Tesseract path that does not exist is refused")
r = post(c, "/ocr/settings", {"ocr_enabled": "on", "ocr_tesseract_path": "", "ocr_lang": "eng"}); assert r.status_code == 303
env_has = i1.get("/ocr/status.json").json()["engine"]["ocr_ready"]
IMG = png()
r = post(i1, f"/ocr/result/{rid}/upload", files={"file": ("restore.png", IMG, "image/png")}); assert r.status_code == 303 and "Stored" in r.headers["location"], r.headers["location"]
it = db.execute("SELECT * FROM linux_evid_items WHERE op='attachment:restore.png'").fetchone(); assert it["sha256"] == sha(IMG) and it["mime"] == "image/png" and it["collector"] == "upload"; ok("the screenshot is stored with its SHA-256, MIME type and a custody chain")
if not env_has:
    row = wait("SELECT * FROM ocr_results WHERE src_kind='item' AND src_id=? AND state IN ('no_engine','done')", (it["id"],)); assert row["state"] == "no_engine"; ok("no engine installed: the upload waits as no_engine and the page explains it")
    assert "No OCR engine" in i1.get(f"/ocr/result/{rid}").text
post(c, "/ocr/settings", {"ocr_enabled": "on", "ocr_tesseract_path": FAKE, "ocr_lang": "eng"})
row = wait("SELECT * FROM ocr_results WHERE src_kind='item' AND src_id=? AND state='done'", (it["id"],), n=60); assert row["engine"] == "tesseract" and row["derived_id"] and row["source_sha256"] == sha(IMG); ok("the scheduler picked the waiting upload up once an engine was configured, and read it")
d = db.execute("SELECT * FROM linux_evid_items WHERE id=?", (row["derived_id"],)).fetchone(); txt = open(d["path"]).read()
assert d["parent_id"] == it["id"] and d["derivation"] == "ocr" and d["sha256"] == sha(txt.encode()) == row["text_sha256"] and "restore verified" in txt; ok("the extracted text is a hashed derived artifact linked to the screenshot")
h = i1.get("/ocr", params={"qs": "restore verified"}); assert h.status_code == 200 and f"/evidence/{d['id']}" in h.text; ok("search finds the text and links the artifact")
pv = i1.get(f"/ocr/item/{it['id']}/preview"); assert pv.status_code == 200 and pv.content == IMG and pv.headers["content-type"] == "image/png"; ok("image preview")
dp = i1.get(f"/evidence/{d['id']}"); assert dp.status_code == 200 and "Text extracted by OCR" in dp.text and sha(IMG) in dp.text; ok("evidence detail of the text shows the OCR panel with the original's hash")
pg = i1.get(f"/ocr/result/{rid}"); assert pg.status_code == 200 and "Supported by the evidence" in pg.text and "restore verified" in pg.text; ok("control view: image, text and the support checks side by side")
assert db.execute("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rid,)).fetchone()[0] is None; ok("nothing is signed automatically")
note = re.search(r"<textarea name=\"note\"[^>]*>(.*?)</textarea>", pg.text, re.S).group(1)
import html; note = html.unescape(note); assert "OCR support: supported" in note
bad = post(i2, f"/linux-evidence/{rid}/signoff", {"decision": "pass", "note": note, "password": "wrong"}); assert bad.status_code == 403
g = post(i2, f"/linux-evidence/{rid}/signoff", {"decision": "pass", "note": note, "password": P}); assert g.status_code == 303 and "Signed" in g.headers["location"]; ok("an ISSO signs on the existing e-signed route with their password, using the pre-filled note")
sg = db.execute("SELECT signoff_by, signoff_esign_id FROM linux_evid_results WHERE id=?", (rid,)).fetchone(); assert sg[0] == "oc_isso2" and sg[1]; assert c.get("/approvals/verify").json()["ok"]; ok("the e-signature is in the ledger and the chain verifies")
v = post(i1, f"/ocr/item/{it['id']}/verify"); assert v.status_code == 303 and "OCR%20verified" in v.headers["location"].replace(" ", "%20"); ok("verify re-hashes original and text")
_a, _b, _c = ib.get(f"/ocr/result/{rid}"), ib.get(f"/ocr/item/{it['id']}/preview"), ib.get("/ocr", params={"qs": "restore verified"}); assert _a.status_code in (403, 404) and _b.status_code in (403, 404) and "0 match(es)" in _c.text, (_a.status_code, _b.status_code, _c.status_code); ok("another customer is refused (403/404) and sees no search hits")
assert au.get(f"/ocr/result/{rid}").status_code == 200 and post(au, f"/ocr/result/{rid}/upload", files={"file": ("a.png", IMG, "image/png")}).status_code == 403 and post(au, "/ocr/settings", {"ocr_enabled": "on"}).status_code in (403, 404); ok("an Auditor reads but cannot upload or change settings")
assert post(i1, "/ocr/settings", {"ocr_enabled": "on"}).status_code in (403, 404) and post(i1, "/ocr/expectations", {"key": "*", "label": "x", "terms": "ab"}).status_code in (403, 404); ok("an ISSO cannot change OCR settings or expectations (platform admin only)")
pdf = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/Contents 4 0 R>>endobj\n4 0 obj<<>>\nstream\nBT 72 720 Td (Access review signed 2026-12-01 ocr-e2e-host) Tj ET\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
r = post(i1, f"/ocr/result/{rid}/upload", files={"file": ("review.pdf", pdf, "application/pdf")}); assert r.status_code == 303
pr = wait("SELECT * FROM ocr_results WHERE src_kind='item' AND src_id=(SELECT id FROM linux_evid_items WHERE op='attachment:review.pdf') AND state IN ('done','empty','failed')"); assert pr["state"] == "done" and pr["method"] == "pdf_text"; ok("a PDF with a text layer is read through the server's worker")
old = c.get("/evidence-package"); assert old.status_code == 303 and old.headers["location"] == "/compliance/export", (old.status_code, old.headers.get("location"))   # Compliance phase 2: the old page redirects to Export auditor package
pk = c.get("/compliance/export"); assert pk.status_code == 200; ok("evidence package page: /evidence-package redirects (303) to /compliance/export, which renders")
print("ALL OCR E2E PASS")
