"""CIS Benchmark upload e2e with SYNTHETIC content only (licensed CIS PDFs are never used in repo tests).
Builds a CIS-style PDF with reportlab, plus CSV and ZIP variants, and drives upload -> preview -> import -> re-import -> new version."""
import os, re, io, sys, csv, zipfile, tempfile, httpx
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=300); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
import time; RUN = str(int(time.time()))[-6:]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cis_synth import RECS, pdf
def upload(name, data):
    r = c.post("/cis/upload", files={"file": (name, data)}); tok = re.search(r"/cis/stage/([0-9a-f]{16})", str(r.url)).group(1); return r, tok

# local parser check (no server)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import cisimport as ci, scanner
p = ci.parse_upload(pdf(), "syn.pdf")[0]; s = ci.stats(p["recs"], p["summary"])
assert s["total"] == 4 and s["summary"] == 4 and not s["missing"], s
r0 = {r["number"]: r for r in p["recs"]}
assert r0["2.1"]["title"].endswith("second line of the header") and r0["1.2.1"]["assessment"] == "Manual" and r0["1.2.1"]["level"] == "Level 2", r0["2.1"]
assert r0["1.1.1"]["audit"].startswith("Run: show config") and r0["1.1.1"]["default"] == "Disabled" and r0["1.1.1"]["cis_controls"][0]["id"] == "8.1"; ok("parser: numbers, wrapped titles, L1/L2, Automated/Manual, all fields, CIS Controls; counts == summary table")
assert re.search(scanner.CIS_RX["PAN-03"], RECS[0][1]) and re.search(scanner.CIS_RX["PAN-01"], RECS[2][1]); ok("config-rule -> CIS title mapping")

r, tok = upload("synthetic-fw.pdf", pdf())
assert "Recommendations" in r.text and ">4<" in r.text and "match" in r.text; ok("PDF preview with counts")
r = c.post(f"/cis/stage/{tok}", data={"product_0": "Synthetic FW "+RUN, "version_0": "1.0.0", "device_type_0": ""})
assert "4 new, 0 updated, 0 unchanged" in r.text, r.text[:3000]; fid = int(re.search(r"/library/(\d+)", str(r.url)).group(1)); ok(f"imported as checklist #{fid}")
lib = c.get(f"/library/{fid}").text; assert "Login Banner" in lib; ok("library shows imported controls")
r, tok = upload("synthetic-fw.pdf", pdf()); r = c.post(f"/cis/stage/{tok}", data={"product_0": "Synthetic FW "+RUN, "version_0": "1.0.0"}); assert "0 new, 0 updated, 4 unchanged" in r.text; ok("re-import dedupes")
r, tok = upload("synthetic-fw-1.1.pdf", pdf("1.1.0", True)); assert "Already in the library" in r.text
r = c.post(f"/cis/stage/{tok}", data={"product_0": "Synthetic FW "+RUN, "version_0": "1.1.0"}); assert "5 new" in r.text and f"cis:synthetic-fw-{RUN}:1-1-0" in r.text; ok("new version kept separately")
lt = c.get("/library?kind=cis").text; assert lt.count("CIS Synthetic Firewall Benchmark") >= 2 and "1.0.0" in lt and "1.1.0" in lt; ok("old version retained")
out = io.StringIO(); w = csv.writer(out); w.writerow(["Recommendation #", "Title", "Profile", "Assessment Status", "Description", "Audit Procedure", "Remediation Procedure", "CIS Safeguards"])
w.writerow(["3.1", "Ensure CSV thing", "Level 1", "Automated", "d", "a", "r", "4.8"]); w.writerow(["3.2", "Ensure CSV other", "Level 2", "Manual", "d", "a", "r", ""])
r, tok = upload("bench.csv", out.getvalue().encode()); assert "Column mapping" in r.text and 'value="0" selected' in r.text; ok("CSV column-mapping UI with guesses")
r = c.post(f"/cis/stage/{tok}", data={"product_0": "CSV Bench "+RUN, "version_0": "2.0", "map_0_number": "0", "map_0_title": "1", "map_0_profile": "2", "map_0_assessment": "3", "map_0_audit": "5", "map_0_remediation": "6"})
assert "2 new" in r.text; ok("CSV import with mapping")
zb = io.BytesIO(); z = zipfile.ZipFile(zb, "w"); z.writestr("x/syn.pdf", pdf("3.0.0")); z.writestr("x/b.csv", out.getvalue()); z.writestr("readme.txt", "hello\n"); z.close()
r, tok = upload("bundle.zip", zb.getvalue()); assert "syn.pdf" in r.text and "b.csv" in r.text; ok("ZIP preview lists PDF + CSV")
r = c.post(f"/cis/stage/{tok}", data={"product_0": "Zip FW "+RUN, "version_0": "3.0.0", "product_1": "Zip CSV "+RUN, "version_1": "1", "map_1_number": "0", "map_1_title": "1", "skip_2": "1"})
assert f"cis:zip-fw-{RUN}:3-0-0: 4 new" in r.text and f"cis:zip-csv-{RUN}:1: 2 new" in r.text, r.text[:2000]; ok("ZIP import")
r, tok = upload("x.pdf", pdf()); r = c.post(f"/cis/stage/{tok}", data={"discard": "1"}); assert "discarded" in r.text; ok("discard")
print("PHASE3 CIS UPLOAD OK")
