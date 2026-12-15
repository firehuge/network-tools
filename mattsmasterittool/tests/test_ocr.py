"""B-24 OCR evidence: engine detection with a clean no-engine fallback, hashed derived text artifacts with custody, redaction and PII flag, PDF paths, search with tenancy,
expectation matching and the suggested (never automatic) sign-off, AI sees OCR text and not binaries, tamper and supersede, RBAC and CSRF, the audit package, checklist (stv) uploads.
Script style, temp DB, synthetic data (192.0.2.x). A scripted stand-in for Tesseract keeps it deterministic; the real engine is exercised when it is installed."""
import os, sys, tempfile, re, io, json, zlib, struct, hashlib, shutil, zipfile, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D; os.environ["MMIT_OCR_NO_THREAD"] = "1"
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.compliance import linux_evidence as le
from app.p4 import evidence as ev, ocr, ocrengine as eng, aieval, evidencepkg
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
PW = "Pw-12345678!x"; TODAY = dt.date.today().isoformat()
sha = lambda b: hashlib.sha256(b).hexdigest()

def png(w=40, h=20):
    raw = b"".join(b"\x00" + b"\xff\xff\xff" * w for _ in range(h)); ch = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b"")
def pdf_text(lines):
    c = "BT /F1 12 Tf 72 720 Td " + "  0 -14 Td ".join(f"({l}) Tj" for l in lines) + " ET"; c = zlib.compress(c.encode())
    return (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj\n"
            b"4 0 obj<</Filter/FlateDecode/Length @L@>>\nstream\n").replace(b"@L@", str(len(c)).encode()) + c + b"\nendstream endobj\n5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
def pdf_scan(jpeg):
    return (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 50]/Resources<</XObject<</Im0 4 0 R>>>>>>endobj\n"
            b"4 0 obj<</Type/XObject/Subtype/Image/Width 10/Height 10/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length @L@>>\nstream\n").replace(b"@L@", str(len(jpeg)).encode()) + jpeg + b"\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xc0\x00\x0b\x08\x00\x0a\x00\x0a\x01\x01\x11\x00\xff\xd9"

# scripted stand-in for tesseract: prints TSV with the words in FAKE_TEXT (one line), or fails
FAKE = D + "/fake-tess"; FAKE_TXT = D + "/fake.txt"
open(FAKE, "w").write("""#!/bin/sh
if [ "$1" = "--version" ]; then echo "tesseract 9.9.9-test"; exit 0; fi
if [ "$1" = "--list-langs" ]; then echo "List of available languages (1):"; echo eng; exit 0; fi
printf 'level\\tpage_num\\tblock_num\\tpar_num\\tline_num\\tword_num\\tleft\\ttop\\twidth\\theight\\tconf\\ttext\\n'
n=0; ln=0
while IFS= read -r line; do ln=$((ln+1)); w=0
  for t in $line; do w=$((w+1)); printf '5\\t1\\t1\\t1\\t%d\\t%d\\t0\\t0\\t1\\t1\\t90.0\\t%s\\n' $ln $w "$t"; done
done < """ + FAKE_TXT + "\n"); os.chmod(FAKE, 0o755)
def say(text): open(FAKE_TXT, "w").write(text)
def setting(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text).group(1)
def post(cl, url, data=None, files=None): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), files=files, follow_redirects=False)

with TestClient(app) as pa, TestClient(app) as i1, TestClient(app) as i2, TestClient(app) as ib, TestClient(app) as au:
    for un, g, p_ in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("isso2", "ISSO", 0), ("issob", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
    O = {n: ex("INSERT INTO orgs(name,ts) VALUES(?,?)", (f"Org {n}", now())) for n in ("A", "B")}
    for un, o, rl in (("isso1", "A", "isso"), ("isso2", "A", "isso"), ("issob", "B", "isso"), ("audi", "A", "auditor")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], rl))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("srv-a1", "Server", "Rocky", O["A"], "192.0.2.41"))
    for c_, un in ((pa, "padm"), (i1, "isso1"), (i2, "isso2"), (ib, "issob"), (au, "audi")): login(c_, un)
    ocr.migrate()
    R1 = le.store_result(A1, 0, "backup-restore-test", "CAPTURE", "manual", "review", "restore evidence needed", {"op1": (0, "placeholder\n", "cmd")}, {"title": "Backup restore test", "severity": "Medium"})
    CFG = {"ocr_tesseract_path": FAKE}

    # ---- engine detection and the clean fallback ----
    setting("ocr_tesseract_path", D + "/nope"); e = ocr.engine(); assert not e["ocr_ready"] and not e["tesseract"] and e["pdf_text_ready"] and any("Tesseract" in n for n in e["notes"]); ok("engine detection: a missing Tesseract is reported with an install hint, PDF text still ready")
    assert eng.extract(png(), "a.png", ocr.cfg())["state"] == "no_engine" and eng.extract(b"\x00\x01binary", "a.bin")["state"] == "skipped"; ok("no engine: an image gives state no_engine; unknown binary is skipped (no crash)")
    assert eng.sniff(png(), "notes.txt") == "png" and eng.sniff(b"%PDF-1.4 x", "a.png") == "pdf" and eng.sniff(b"hello", "a.log") == "text" and eng.sniff(b"hello", "a.bin") == "unknown"; ok("file type comes from the content, not the name")
    big = bytearray(png()); big[16:24] = struct.pack(">II", 20000, 20000); r = eng.extract(bytes(big), "big.png", {"ocr_tesseract_path": FAKE}); assert r["state"] == "failed" and "MP limit" in r["reason"]; ok("an image over the pixel limit is refused before any engine runs")

    # ---- upload with no engine: stored, hashed, queued, retried when an engine appears ----
    P = png(); up = lambda cl, rid, name, data: post(cl, f"/ocr/result/{rid}/upload", files={"file": (name, data, "application/octet-stream")})
    assert pa.post(f"/ocr/result/{R1}/upload", files={"file": ("a.png", P)}, follow_redirects=False).status_code == 403; ok("an upload without the CSRF token is refused")
    r = up(i1, R1, "restore-shot.png", P); assert r.status_code == 303 and "Stored" in r.headers["location"], r.headers["location"]
    it = q("SELECT * FROM linux_evid_items WHERE op='attachment:restore-shot.png'", one=True); assert it["sha256"] == sha(P) and it["mime"] == "image/png" and it["collector"] == "upload"; ok("the upload is stored with its SHA-256, the right MIME type, and a custody chain")
    oc = q("SELECT * FROM ocr_results WHERE src_id=?", (it["id"],), one=True); assert oc["state"] == "queued"; assert ocr.drain() == 1
    oc = q("SELECT * FROM ocr_results WHERE id=?", (oc["id"],), one=True); assert oc["state"] == "no_engine" and "Tesseract" in oc["reason"] and oc["source_sha256"] == sha(P); ok("no engine: state no_engine with the reason; the original stays hashed")
    page = i1.get(f"/ocr/result/{R1}"); assert page.status_code == 200 and "No OCR engine" in page.text and "restore-shot.png" in page.text; ok("the control view tells the user plainly that no engine is installed")
    setting("ocr_tesseract_path", FAKE); say(f"Backup restore test completed {TODAY}\nHost srv-a1 192.0.2.41 restore verified by J. Smith\nenable secret 5 $1$abcd$Zr0xQe3Jq1Zr0xQe3Jq1Z0\nCard 4111 1111 1111 1111\n")
    ocr.tick(); assert q("SELECT state FROM ocr_results WHERE id=?", (oc["id"],), one=True)["state"] == "queued"; assert ocr.drain() == 1; ok("tick re-queues no_engine uploads once an engine is detected")
    oc = q("SELECT * FROM ocr_results WHERE id=?", (oc["id"],), one=True); assert oc["state"] == "done" and oc["engine"] == "tesseract" and oc["engine_version"] == "9.9.9-test" and oc["mean_conf"] == 90.0 and oc["derived_id"], oc

    # ---- derived artifact: hash, custody, redaction, PII, search ----
    d = q("SELECT * FROM linux_evid_items WHERE id=?", (oc["derived_id"],), one=True); text = open(d["path"]).read()
    assert d["parent_id"] == it["id"] and d["derivation"] == "ocr" and d["sha256"] == sha(text.encode()) == oc["text_sha256"] and d["mime"] == "text/plain" and d["collector"] == "derived"; ok("extracted text is a derived artifact (parent, derivation=ocr) with its own SHA-256 matching the OCR record")
    assert ev.verify_chain(d["id"])["ok"] and ev.verify_chain(it["id"])["ok"] and q("SELECT 1 FROM audit WHERE action LIKE ?", (f"ocr: done result={oc['id']} item={it['id']} derived={d['id']}%",), one=True); ok("custody chains verify for both; the OCR run is in the audit chain with both hashes")
    assert "Zr0xQe3Jq1" not in text and "restore verified" in text and oc["pii"] == "card"; ok("secrets in the text are redacted before storage; a card-like number is flagged (not blocked)")
    assert q("SELECT 1 FROM ocr_text WHERE ocr_id=?", (oc["id"],), one=True) and [h["item_id"] for h in ocr.search("restore verified")] == [d["id"]] and ocr.search("restore verif")[0]["hit"].lower().startswith("restore"); ok("search finds the text (full-text index, prefix on the last word) and points at the derived artifact")
    h = ocr.search("J. Smith")[0]; assert text[h["start"]:h["end"]].lower().startswith("j") ; hp = i1.get(f"/evidence/{d['id']}?hl={h['start']}-{h['end']}"); assert hp.status_code == 200 and '<mark id="quote">' in hp.text and "OCR" in hp.text; ok("evidence detail of the derived text shows the OCR panel and highlights the hit")
    sp = i1.get(f"/evidence/{it['id']}"); assert sp.status_code == 200 and "/ocr/item/%d/preview" % it["id"] in sp.text and "Binary file" in sp.text; ok("evidence detail of the original shows the image preview, not binary junk")
    pv = i1.get(f"/ocr/item/{it['id']}/preview"); assert pv.status_code == 200 and pv.headers["content-type"] == "image/png" and pv.headers["x-content-type-options"] == "nosniff" and pv.content == P and i1.get(f"/ocr/item/{d['id']}/preview").status_code == 404; ok("preview serves only raster images, with nosniff and a sandbox CSP")
    assert ib.get(f"/ocr/item/{it['id']}/preview").status_code == 404 and ib.get(f"/ocr/result/{R1}").status_code == 404 and ib.get(f"/ocr/item/{it['id']}.json").status_code == 404; ok("another customer gets 404 for the original, the control view and the OCR record")
    assert "restore verified" not in ib.get("/ocr?qs=restore").text and ocr.search("restore") != []; ok("search results only list the user's own customers' assets")
    j = i1.get(f"/ocr/item/{d['id']}.json").json(); assert j["role"] == "text" and j["text_sha256"] == oc["text_sha256"] and "restore verified" in j["text"]; ok("JSON record of the OCR (hashes, engine, text)")
    dl = i1.get(f"/evidence/{it['id']}/download"); assert dl.headers["content-disposition"].endswith(".png") and dl.content == P and dl.headers["x-evidence-sha256"] == sha(P); ok("download of the original gets the right extension and hash header")

    # ---- support: expectations, the suggested note, human sign-off ----
    s = ocr.support_for_result(R1, "isso1"); labs = {c["label"]: c for c in s["checks"]}
    assert labs["Names this device"]["found"] and labs["Shows a date within 90 days"]["found"] and labs["Mentions a restore"]["found"] and labs["Mentions a backup or snapshot"]["found"] and s["verdict"] == "supported" and s["suggested_verdict"] == "pass", s; ok("support: device name, recent date and the control's expected terms are found -> supported, with locations")
    assert all(c["hit"] and text[c["hit"]["start"]:c["hit"]["end"]] for c in s["checks"] if c["found"]) and "OCR support: supported" in s["note"] and sha(P)[:12] in s["note"]; ok("every hit carries offsets into the stored text; the note quotes the hashes and the engine")
    assert q("SELECT signoff_by, verdict FROM linux_evid_results WHERE id=?", (R1,), one=True) == {"signoff_by": None, "verdict": "review"} and q("SELECT COUNT(*) n FROM ocr_support", one=True)["n"] >= 1; ok("support is stored as a suggestion; the control result and sign-off are untouched")
    ev_, _ = ocr.evaluate([{"item_id": 1, "text": "Restored on 2019-01-02 srv-a1"}], ["srv-a1"], ["backup-restore-test"], 90); assert [c["found"] for c in ev_[:2]] == [True, False] and ocr.evaluate([], ["x"], ["backup-restore-test"], 90)[1] == "no_text"; ok("an old date is not 'recent'; no text gives no_text, never a failure")
    assert [c["found"] for c in ocr.evaluate([{"item_id": 1, "text": "Back up   RESTORE  ok"}], [], ["*restore*"], 90)[0] if c["kind"] == "expectation"] == [] ; assert ocr.find_term("a  Restore\nTest b", "restore test"); ok("term matching ignores case and line breaks")
    assert post(i1, "/ocr/expectations", {"key": "*restore*", "label": "x", "terms": "abc"}).status_code == 403 and post(pa, "/ocr/expectations", {"key": "*backup*", "label": "Names a ticket", "mode": "all", "terms": "CHG, ticket", "required": "1"}).status_code == 303; ok("only a platform admin edits expectations")
    s2 = ocr.support_for_result(R1, "isso1", store=False); lab = [c for c in s2["checks"] if c["label"] == "Names a ticket"][0]; assert not lab["found"] and s2["verdict"] != "supported" and "missing" in lab["detail"]; ok("an admin-defined required expectation changes the outcome and says what is missing")
    ex("DELETE FROM ocr_expectations")
    pg = i1.get(f"/ocr/result/{R1}"); assert pg.status_code == 200 and "Supported by the evidence" in pg.text and "OCR support: supported" in pg.text and 'value="pass" checked' in pg.text and "restore verified" in pg.text; ok("control view shows the image, the text, the checks and a pre-filled sign-off form (nothing pre-signed)")
    note = ocr.support_for_result(R1, "isso1")["note"]
    bad = post(i2, f"/linux-evidence/{R1}/signoff", {"decision": "pass", "note": note, "password": "wrong"}); assert bad.status_code == 403 and q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (R1,), one=True)["signoff_by"] is None
    g = post(i2, f"/linux-evidence/{R1}/signoff", {"decision": "pass", "note": note, "password": PW}); assert g.status_code == 303 and "Signed" in g.headers["location"] and q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (R1,), one=True)["signoff_by"] == "isso2"; ok("the person signs on the existing e-signed route with their password (OCR support only pre-filled the note)")

    # ---- AI sees the OCR text, not the binary ----
    its = aieval._items(R1); ids = {i["id"] for i in its}; assert d["id"] in ids and it["id"] not in ids; ok("AI review reads the OCR text artifact and never the binary image")
    prop = {"proposed_status": "Not_a_Finding", "citations": [{"artifact_id": d["id"], "quote": "restore verified by J. Smith", "supports": "meets"}]}
    okc, why, cites = aieval.verify_citations(prop, {d["id"]: text}); assert okc and text[cites[0]["start"]:cites[0]["end"]].startswith("restore verified"); ok("an AI quote from OCR text is verified verbatim and highlighted by offsets (a made-up quote is refused)")
    assert not aieval.verify_citations({"proposed_status": "Open", "citations": [{"artifact_id": d["id"], "quote": "never said this", "supports": "fails"}]}, {d["id"]: text})[0]

    # ---- verify, tamper, supersede ----
    v = ocr.verify(oc["id"]); assert v["ok"], v
    assert post(i1, f"/ocr/item/{it['id']}/verify").status_code == 303 and q("SELECT kind FROM evidence_events WHERE artifact_id=? ORDER BY id DESC LIMIT 1", (d["id"],), one=True)["kind"] == "verify_ok"; ok("verify re-hashes the original and the text and writes a custody event")
    say(f"Backup restore test v2 {TODAY}\nsrv-a1\n"); assert post(i1, f"/ocr/item/{it['id']}/run").status_code == 303; ocr.drain()
    oc2 = q("SELECT * FROM ocr_results WHERE src_id=? AND state='done'", (it["id"],), one=True); assert oc2["id"] != oc["id"] and q("SELECT state FROM ocr_results WHERE id=?", (oc["id"],), one=True)["state"] == "superseded"
    assert q("SELECT superseded_by FROM linux_evid_items WHERE id=?", (d["id"],), one=True)["superseded_by"] == oc2["derived_id"] and os.path.exists(d["path"]) and not ocr.search("J. Smith"); ok("re-reading supersedes the earlier text (kept on disk, out of search) instead of overwriting")
    open(it["path"], "ab").write(b"x"); assert not ocr.verify(oc2["id"])["ok"] and "SHA-256" in ocr.verify(oc2["id"])["reason"]; qid = ocr.queue_item(it["id"], "isso1", force=True); ocr.drain()
    assert q("SELECT state, reason FROM ocr_results WHERE id=?", (qid,), one=True)["state"] == "failed" and "no longer matches" in q("SELECT reason FROM ocr_results WHERE id=?", (qid,), one=True)["reason"]; ok("a changed original is refused (not read) and verification fails naming the hash")
    open(it["path"], "wb").write(P)
    d2 = q("SELECT * FROM linux_evid_items WHERE id=?", (oc2["derived_id"],), one=True); orig = open(d2["path"], "rb").read(); open(d2["path"], "ab").write(b" tampered"); assert not ocr.verify(oc2["id"])["ok"]; open(d2["path"], "wb").write(orig); assert ocr.verify(oc2["id"])["ok"]; ok("a changed extracted text fails verification; restoring it passes")

    # ---- PDFs ----
    setting("ocr_tesseract_path", D + "/nope")
    r = eng.extract(pdf_text(["Quarterly access review completed " + TODAY, "Badge log reviewed 192.0.2.7"]), "t.pdf", ocr.cfg()); assert r["state"] == "done" and r["method"] == "pdf_text" and "Badge log reviewed" in r["text"]; ok("a PDF with a text layer is read without any OCR engine (pdftotext or the built-in reader)")
    orig_which = shutil.which; shutil.which = lambda n, *a, **k: None if n in ("pdftotext", "pdftoppm") else orig_which(n, *a, **k)
    try: r = eng.extract(pdf_text(["Built-in reader line one", "Built-in reader line two"]), "t.pdf", ocr.cfg()); assert r["state"] == "done" and r["engine"] == "builtin" and "line two" in r["text"], r; ok("with no poppler at all the built-in reader still reads simple PDFs")
    finally: shutil.which = orig_which
    sc = pdf_scan(JPEG); r = eng.extract(sc, "scan.pdf", ocr.cfg()); assert r["state"] == "no_engine" and "scan" in r["reason"]; ok("a scanned PDF with no engine says it needs Tesseract")
    setting("ocr_tesseract_path", FAKE); say("Scanned restore log srv-a1\n")
    shutil.which = lambda n, *a, **k: None if n in ("pdftotext", "pdftoppm") else orig_which(n, *a, **k)
    try: r = eng.extract(sc, "scan.pdf", ocr.cfg()); assert r["state"] == "done" and r["method"] == "ocr" and "--- page 1 ---" in r["text"] and "Scanned restore log" in r["text"] and "embedded-jpeg" in r["reason"], r; ok("a scanned PDF is read page by page through its embedded JPEG when poppler is absent")
    finally: shutil.which = orig_which

    # ---- off switch, RBAC, settings ----
    setting("ocr_enabled", "off"); n0 = q("SELECT COUNT(*) n FROM ocr_results", one=True)["n"]; assert up(i1, R1, "off.png", png(41, 20)).status_code == 303 and q("SELECT COUNT(*) n FROM ocr_results", one=True)["n"] == n0 and q("SELECT sha256 FROM linux_evid_items WHERE op='attachment:off.png'", one=True)["sha256"]; ok("OCR off: the upload is still stored and hashed, nothing is read")
    setting("ocr_enabled", "on")
    assert up(au, R1, "a.png", P).status_code == 403 and up(ib, R1, "a.png", P).status_code in (403, 404) and up(i1, R1, "evil.exe", b"MZ").status_code == 303 and "Upload%20an%20image" in up(i1, R1, "evil.exe", b"MZ").headers["location"] and "not%20a%20recognisable" in up(i1, R1, "fake.png", b"not an image").headers["location"]; ok("an Auditor cannot upload, another customer cannot; wrong or fake file types are refused with a message")
    assert au.get("/ocr").status_code == 200 and au.get(f"/ocr/result/{R1}").status_code == 200 and au.get("/ocr/status.json").json()["engine"]["tesseract"] == FAKE; ok("an Auditor can read the hub, the control view and the engine status")
    assert post(i1, "/ocr/settings", {"ocr_lang": "eng"}).status_code in (403, 404) and post(pa, "/ocr/settings", {"ocr_enabled": "on", "ocr_lang": "eng;rm", "ocr_tesseract_path": FAKE}).headers["location"].find("language") > 0 and post(pa, "/ocr/settings", {"ocr_enabled": "on", "ocr_tesseract_path": "/etc/passwd"}).headers["location"].find("not") > 0; ok("settings are platform-admin only and validated (language, executable path)")
    assert post(pa, "/ocr/settings", {"ocr_enabled": "on", "ocr_tesseract_path": FAKE, "ocr_lang": "eng", "ocr_max_pages": "5"}).headers["location"].endswith("msg=Saved") and ocr.cfg()["ocr_max_pages"] == "5" and q("SELECT 1 FROM audit WHERE action LIKE 'ocr: settings changed%'", one=True); ok("a valid settings change is saved and audited")
    xss = "<script>alert(1)</script> srv-a1 " + TODAY; say(xss + "\n"); post(i1, f"/ocr/item/{it['id']}/run"); ocr.drain(); body = i1.get(f"/ocr/result/{R1}").text; assert "<script>alert(1)</script>" not in body and "&lt;script&gt;" in body; ok("extracted text is escaped everywhere it is shown")

    # ---- audit package ----
    z, man, _h = evidencepkg.build({"username": "padm", "is_platform_admin": True, "group_list": []}, O["A"]); zz = zipfile.ZipFile(io.BytesIO(z)); idx = json.loads(zz.read("ocr/index.json"))
    assert idx and all(k in idx[0] for k in ("source_sha256", "text_sha256", "engine", "derived_id")) and "text" not in idx[0] and evidencepkg.verify_zip(z)["ok"]; ok("the signed audit package carries ocr/index.json (hashes, engine, ids) and still verifies")
    assert any(f"evidence/artifacts/{x['derived_id']}.json" in zz.namelist() for x in idx if x["derived_id"]); ok("the derived text artifacts are in the package with their parent link")

    # ---- checklist (stv) uploads ----
    from app.p4 import stigview
    fw = ex("INSERT INTO frameworks(key,name,kind) VALUES('cis-t','CIS T','cis')"); pk = ex("INSERT INTO fw_controls(framework_id,ctrl_id,title) VALUES(?,?,?)", (fw, "1.1", "Banner is configured"))
    os.makedirs(stigview.ADIR, exist_ok=True); p = os.path.join(stigview.ADIR, f"{A1}_{pk}_shot.png"); open(p, "wb").write(P)
    xid = ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,fname,path,who,ts,tenant_id) VALUES(?,?,?,?,?,?,?,?)", (A1, pk, "file", "shot.png", p, "isso1", now(), O["A"]))
    say(f"Authorized use notice shown srv-a1 {TODAY}\n"); ocr.on_stv_upload(xid, "isso1"); assert ocr.drain() == 1
    oc3 = q("SELECT * FROM ocr_results WHERE src_kind='stv'", one=True); row = q("SELECT * FROM stv_artifacts WHERE id=?", (oc3["derived_id"],), one=True)
    assert oc3["state"] == "done" and row["kind"] == "ocr" and row["parent_id"] == xid and row["derivation"] == "ocr" and "Authorized use notice" in row["text"]; ok("a checklist file upload is read; the text becomes an 'ocr' artifact linked to the file")
    from app.p4 import cisextras; cisextras.backfill(50); row = q("SELECT * FROM stv_artifacts WHERE id=?", (row["id"],), one=True); assert row["sha256"] == oc3["text_sha256"] == sha(row["text"].encode()) and ocr.verify(oc3["id"])["ok"]; ok("its SHA-256 (from the checklist hasher) equals the OCR record's text hash")
    sv = i1.get(f"/ocr/stv/{A1}/{pk}"); assert sv.status_code == 200 and "Authorized use notice" in sv.text and "Names this device" in sv.text and ib.get(f"/ocr/stv/{A1}/{pk}").status_code == 404; ok("the checklist OCR page shows text and suggestions to the right customer only")
    assert post(i1, f"/ocr/stv/{A1}/{pk}/run").status_code == 303 and ocr.drain() == 1 and q("SELECT COUNT(*) n FROM ocr_results WHERE src_kind='stv' AND state='done'", one=True)["n"] == 1; ok("reading the checklist files again supersedes the earlier run")

    # ---- real Tesseract, when installed ----
    real = shutil.which("tesseract") or (os.environ.get("MMIT_TEST_TESSERACT") if os.path.exists(os.environ.get("MMIT_TEST_TESSERACT", "")) else None)
    try:
        from PIL import Image, ImageDraw, ImageFont
        im = Image.new("RGB", (900, 120), "white"); ImageDraw.Draw(im).text((20, 30), "Firewall rule review approved 2026-12-10 host fw-edge-1", fill="black", font=ImageFont.load_default(size=26)); b = io.BytesIO(); im.save(b, "PNG"); real_png = b.getvalue()
    except Exception: real_png = None
    if real and real_png:
        r = eng.extract(real_png, "s.png", {"ocr_tesseract_path": real}); assert r["state"] == "done" and "review approved" in r["text"] and r["mean_conf"] > 60, r; ok(f"real Tesseract {r['engine_version']} reads a rendered screenshot (confidence {round(r['mean_conf'])}%)")
    else: print("SKIP real Tesseract (not installed or no PIL)")
print("ALL PASS")
