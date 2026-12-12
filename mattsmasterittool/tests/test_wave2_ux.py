"""Wave 2 UX: package-grouped findings + one ticket per package, scan progress, scheduled-scan summary."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.db import q, ex
from app.p4 import vulnscan as vs, opsloop
from app import scanner
cid = ex("INSERT INTO vs_creds(name,kind,username,secret_enc,port,created) VALUES('k','ssh','scan','x',22,'now')")
aid = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('LAB-SRV-01','Server','192.0.2.50','up',0)")
tid = ex("INSERT INTO vs_targets(asset_id,host,cred_id) VALUES(?,?,?)", (aid, "lab-srv-01", cid))
def F(cve, pkg, fixed, cvss, pri, kev=0): ex("INSERT INTO vs_findings(target_id,asset_id,cve,vuln_id,pkg,installed,fixed,cvss,kev,priority,risk,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,'Open')", (tid, aid, cve, cve, pkg, "1.0-1", fixed, cvss, kev, pri, cvss or 0))
F("CVE-1", "curl", "1.0-5", 9.8, "P2"); F("CVE-2", "curl", "1.0-10", 7.5, "P3"); F("CVE-3", "curl", "", 5.0, "P3")
F("CVE-4", "zlib", "1.2-2", 4.0, "P4", kev=1); F("CVE-5", "bash", "", None, "P4")
g = vs.package_groups()
assert [(x["pkg"], x["priority"], x["cvss"], sorted(x["cves"]), x["fixed"], x["kev"]) for x in g] == [
    ("curl", "P2", 9.8, ["CVE-1", "CVE-2"], "1.0-10", 0), ("zlib", "P4", 4.0, ["CVE-4"], "1.2-2", 1)], g
print("PASS grouped view: fixable findings only, one row per package, worst priority/CVSS, highest fixed version, most urgent first")
t1, new = opsloop.package_ticket(tid, "curl", "tester"); assert new
assert {f["cve"] for f in q("SELECT cve FROM vs_findings WHERE ticket_id=?", (t1,))} == {"CVE-1", "CVE-2"}
notes = " ".join(n["note"] for n in q("SELECT note FROM ticket_notes WHERE ticket_id=?", (t1,)))
assert "2 CVEs in curl" in notes and "1.0-10" in notes, notes
assert opsloop.package_ticket(tid, "curl", "tester") == (t1, False)
assert vs.package_groups()[0]["ticket_id"] == t1
print("PASS one remediation ticket per package covers all its fixable CVEs, names the version that fixes them all, and is idempotent")
vs._prog(phase="Collecting package lists", done=1, total=4)
assert vs.PROGRESS["phase"] == "Collecting package lists" and vs.PROGRESS["done"] == 1
print("PASS scan progress is published for the live progress bar")
assert scanner.schedule_summary() == []
ex("INSERT INTO settings(k,v) VALUES('vs_schedule_hours','24') ON CONFLICT(k) DO UPDATE SET v=excluded.v")
assert scanner.schedule_summary() == ["Credentialed vulnerability scan (every 24 h)"]
print("PASS dashboard schedule summary: empty when everything is manual, lists what is turned on")
print("ALL WAVE2 UX PASS")
