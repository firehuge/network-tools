"""About / legal / diagnostics / support zip redaction / full backup temp restore. Usage: BASE."""
import os, re, sys, sqlite3, zipfile, io, httpx, tempfile
B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Origin": B})
assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text

# About / legal public-ish (logged in)
r = c.get("/about"); assert r.status_code == 200 and "About MMIT" in r.text and "Git commit" in r.text; ok("about page")
assert "Version" in r.text
r = c.get("/legal"); assert r.status_code == 200 and "Apache License" in r.text and "2026-11-09-apache-2.0" in r.text; ok("legal Apache-2.0 notice + version")
about = c.get("/about").text
assert "github.com" in about and "Apache License 2.0" in about; ok("About attributions include GitHub links + Apache")
assert "firehuge" in open("NOTICE").read() and ("mc" + "hugh") not in open("NOTICE").read().lower(); ok("NOTICE credits Matt (firehuge), no last name")

# Diagnostics
r = c.get("/diagnostics"); assert r.status_code == 200 and "Diagnostics" in r.text; ok("diagnostics page")
assert "What to do" in r.text or "plain" in r.text.lower() or "fix" in r.text.lower()

# Plant a known secret in settings and ensure support zip excludes it
db = sqlite3.connect(DB); db.execute("INSERT INTO settings(k,v) VALUES('e2e_test_secret','SUPERSECRET_E2E_TOKEN_ZZZ') ON CONFLICT(k) DO UPDATE SET v=excluded.v"); db.commit()
# Also plant agent-like token in a log-ish audit row
db.execute("INSERT INTO audit(ts,who,action) VALUES(datetime('now'),'e2e','token agk_SHOULDBEGONE123 enrollment enr_SHOULDBEGONE456')"); db.commit()

r = c.post("/diagnostics/support-zip"); assert r.status_code == 200 and r.headers.get("content-type","").startswith("application/zip"), r.status_code
z = zipfile.ZipFile(io.BytesIO(r.content))
names = z.namelist(); assert "summary.html" in names and "version.json" in names and "logs.txt" in names; ok("support zip has summary.html")
blob = b"".join(z.read(n) for n in names)
assert b"SUPERSECRET_E2E_TOKEN_ZZZ" not in blob; ok("known settings secret absent from support zip")
assert b"agk_SHOULDBEGONE123" not in blob and b"enr_SHOULDBEGONE456" not in blob; ok("agent/enroll token patterns absent")
assert b"summary.html" in names[0].encode() or z.read("summary.html"); ok("summary readable")
html = z.read("summary.html").decode()
assert "Excluded" in html or "excluded" in html.lower(); ok("summary lists exclusions")

# Full backup encrypt + temp-only roundtrip (never touches live beyond creating backup file under sb dir)
from app.p4 import selfbackup as sb
pp = "E2E-Full-Backup-Pass-12"
raw = sb.build_archive(); enc = sb.encrypt(raw, pp)
result = sb.roundtrip_test_restore(enc, pp)
assert result["ok"] and result["mode"] == "temp-only" and result["users"] >= 1; ok("full backup temp-only restore roundtrip")
# preview_backup does not write live
summary = sb.preview_backup(enc, pp)
assert summary["users"] >= 1 and summary["n_files"] >= 1; ok("restore preview summary without applying")

# install accept helper dry-run (script lives in source tree; may be absent from a thin /opt/mmit sync)
import subprocess, textwrap
_acc = None
for cand in ("install/accept_license.sh",
             os.path.join(os.path.dirname(__file__), "..", "install", "accept_license.sh")):
    if os.path.isfile(cand):
        _acc = cand; break
if not _acc:
    from tests.e2e_skip import skip
    skip("install/accept_license.sh not present in this tree (sync install/ to TEST)")
r = subprocess.run(["bash", _acc], capture_output=True, text=True, env={**os.environ, "ACCEPT_RECORD_DIR": tempfile.mkdtemp(), "MMIT_ACCEPT_LICENSE": ""})
assert r.returncode != 0; ok("accept_license refuses without ACCEPT in non-interactive")
td = tempfile.mkdtemp()
r = subprocess.run(["bash", _acc], capture_output=True, text=True, env={**os.environ, "ACCEPT_RECORD_DIR": td, "MMIT_ACCEPT_LICENSE": "yes"})
assert r.returncode == 0 and os.path.exists(os.path.join(td, "license_accepted.txt")); ok("MMIT_ACCEPT_LICENSE=yes records acceptance")
body = open(os.path.join(td, "license_accepted.txt")).read()
assert "notice_version=2026-11-09-apache-2.0" in body and "accepted_at=" in body; ok("acceptance record has time+version")

db.execute("DELETE FROM settings WHERE k='e2e_test_secret'"); db.commit()
print("ALL SITEINFO PASS")
