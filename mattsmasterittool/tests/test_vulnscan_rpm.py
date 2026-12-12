"""RPM (Fedora/RHEL/Rocky/Alma) vulnerability scanning from vendor dnf advisories: parsing dnf5 + dnf4 output and end-to-end findings. No network."""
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
from app.p4 import vulnscan as vs
OSR = 'NAME="Fedora Linux"\nVERSION_ID=45\nID=fedora\nPRETTY_NAME="Fedora Linux 45 (Server Edition)"\n'
PK = "curl\t0:8.21.0-6.fc45\tcurl\nlibcurl\t0:8.21.0-6.fc45\tlibcurl\nbash\t0:5.3.0-2.fc45\tbash\n"
DNF5_LIST = """Name                   Type     Severity                       Package              Issued
FEDORA-2026-37b304a832 security Low         curl-8.21.0-13.fc45.x86_64 2026-12-10 01:45:40
FEDORA-2026-37b304a832 security Low      libcurl-8.21.0-13.fc45.x86_64 2026-12-10 01:45:40
"""
DNF5_INFO = """Name        : FEDORA-2026-37b304a832
Title       : curl-8.21.0-13.fc45
Severity    : Low
Description : Resolves: CVE-2026-107929, CVE-2026-94266
Reference   :
  Title     : CVE-2026-107929 curl: local interface connection reuse mixup [fedora-all]
"""
out = OSR + "===MMIT===\n" + PK + "===ADVLIST===\n" + DNF5_LIST + "===ADVINFO===\n" + DNF5_INFO
osn, eco, pk = r = vs.parse_linux(out)
assert osn.startswith("Fedora Linux 45") and eco == "RPM:fedora" and ("curl", "8.21.0-6.fc45") in pk, (osn, eco, pk)
adv = sorted(r.adv)
assert adv == [("FEDORA-2026-37b304a832", "Low", "curl", "8.21.0-13.fc45", ["CVE-2026-107929", "CVE-2026-94266"], "curl-8.21.0-13.fc45"),
               ("FEDORA-2026-37b304a832", "Low", "libcurl", "8.21.0-13.fc45", ["CVE-2026-107929", "CVE-2026-94266"], "curl-8.21.0-13.fc45")], adv
print("PASS dnf5 advisory list + info -> per-package fixes with CVEs")

DNF4_LIST = "RLSA-2026:1234 Important/Sec. openssl-libs-1:3.0.7-27.el9.x86_64\n"
DNF4_INFO = "===============\n  openssl security update\n===============\n  Update ID: RLSA-2026:1234\n   Severity: Important\n       CVEs: CVE-2026-0001\n           : CVE-2026-0002\n"
a4 = vs.parse_advisories(DNF4_LIST, DNF4_INFO)
assert a4 == [("RLSA-2026:1234", "Important", "openssl-libs", "3.0.7-27.el9", ["CVE-2026-0001", "CVE-2026-0002"], "")], a4
print("PASS dnf4 updateinfo (RHEL/Rocky/Alma) parses, epoch stripped")
assert vs.parse_linux(OSR + "===MMIT===\n" + PK).adv == ()
print("PASS no advisory section (Debian/Ubuntu or patched host) -> no vendor hits")

# end to end: scan creates findings with the vendor fix; after the patch they turn Fixed
cid = ex("INSERT INTO vs_creds(name,kind,username,secret_enc,port,created) VALUES('k','ssh','scan','x',22,'now')")
aid = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('LAB-FED-01','Server','192.0.2.60','up',0)")
tid = ex("INSERT INTO vs_targets(asset_id,host,cred_id) VALUES(?,?,?)", (aid, "192.0.2.60", cid))
state = {"out": out}
vs._secret = lambda c: {}
vs.COLLECT["ssh"] = lambda h, p, u, s: vs.parse_linux(state["out"])
vs.match_online = lambda t: (_ for _ in ()).throw(AssertionError("RPM:fedora must not go to OSV")) if any(e.startswith("RPM:") for e, _, _ in t) else ({}, 0)
vs.epss_refresh = lambda c: 0
vs.run_scan("tester", [tid])
f = q("SELECT * FROM vs_findings WHERE target_id=? ORDER BY pkg, cve", (tid,))
assert [(x["pkg"], x["cve"], x["installed"], x["fixed"], x["status"]) for x in f] == [
    ("curl", "CVE-2026-107929", "8.21.0-6.fc45", "8.21.0-13.fc45", "Open"), ("curl", "CVE-2026-94266", "8.21.0-6.fc45", "8.21.0-13.fc45", "Open"),
    ("libcurl", "CVE-2026-107929", "8.21.0-6.fc45", "8.21.0-13.fc45", "Open"), ("libcurl", "CVE-2026-94266", "8.21.0-6.fc45", "8.21.0-13.fc45", "Open")], [dict(x) for x in f]
assert f[0]["vuln_id"] == "FEDORA-2026-37b304a832" and f[0]["cvss"] == 3.0
t = q("SELECT * FROM vs_targets WHERE id=?", (tid,), one=True); assert t["last_status"] == "ok" and t["ecosystem"] == "RPM:fedora"
print("PASS scan of an RPM host records vendor-advisory findings (installed -> fixed, severity-based score)")
state["out"] = OSR + "===MMIT===\n" + PK.replace("8.21.0-6", "8.21.0-13")
vs.run_scan("tester", [tid])
assert {x["status"] for x in q("SELECT status FROM vs_findings WHERE target_id=?", (tid,))} == {"Fixed"}
print("PASS after the update the next scan marks them Fixed")
print("ALL RPM VULNSCAN PASS")
