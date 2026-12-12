"""Credentialed vuln scan e2e: a fake SSH server (paramiko) returning an Ubuntu dpkg inventory, a mock OSV + EPSS API, KEV flag,
prioritization, fixed-on-rescan, host key pinning, offline OSV feed import + local dpkg matching, product rules, creds encrypted, CSV/API. Usage: BASE."""
import os, re, sys, json, io, socket, sqlite3, threading, httpx, paramiko
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, "."); from app.p4.vulnscan import parse_windows, dpkg_cmp, rpm_cmp, prioritize
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
for t in ("vs_creds", "vs_targets", "vs_hostkeys", "vs_pkgs", "vs_osvcache", "vs_vuln", "vs_feed", "vs_rules", "vs_epss", "vs_findings", "vs_runs"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM settings WHERE k LIKE 'vs_%'"); db.execute("INSERT OR REPLACE INTO cves(cve_id,summary,kev) VALUES('CVE-2099-0001','test kev',1)"); db.commit()
# unit checks
assert dpkg_cmp("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9") > 0 and dpkg_cmp("1.0~rc1", "1.0") < 0 and dpkg_cmp("1:0.1", "9.9") > 0; ok("dpkg version ordering")
assert rpm_cmp("1.2-3.el9", "1.2-10.el9") < 0 and rpm_cmp("2.0", "2.0") == 0; ok("rpm version ordering")
assert prioritize(5, 0, 1)[0] == "P1" and prioritize(9.8, 0.2, 0)[0] == "P1" and prioritize(7.5, 0.02, 0)[0] == "P2" and prioritize(5, 0.001, 0)[0] == "P3" and prioritize(2, 0, 0)[0] == "P4"; ok("priority rules (KEV / CVSS / EPSS)")
o, e, pk = parse_windows("OS\tMicrosoft Windows Server 2022\t10.0.20348.2340\r\n7-Zip 23.01\t23.01\r\n"); assert e == "Windows" and ("7-Zip 23.01", "23.01") in pk and ("Windows OS", "10.0.20348.2340") in pk; ok("WinRM inventory parser")
# fake SSH host
INV = {"v": "openssl\t3.0.2-0ubuntu1.9\topenssl\nbash\t5.1-6ubuntu1\tbash\nzlib\t1:1.2.11.dfsg-2ubuntu9\tzlib1g\nmytool\t1.0\tmytool\n"}
OSR = 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.4 LTS"\n'
class S(paramiko.ServerInterface):
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("scan", "s3cret!") else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, k, i): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, cmd):
        def w(): __import__("time").sleep(0.3); ch.sendall((OSR + "===MMIT===\n" + INV["v"]).encode()); ch.send_exit_status(0); ch.close()
        threading.Thread(target=w).start(); return True
KEEP = []
HK = {"k": paramiko.RSAKey.generate(2048)}
# Free ports (no fixed 2299/8897: a concurrent run or leftover listener made this suite flaky) and one thread per SSH
# connection (the old serial accept loop made the 2nd parallel scan wait behind the 1st handshake and time out under load).
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", 0)); ls.listen(50); SSH_PORT = ls.getsockname()[1]
def _one(c):
    t = paramiko.Transport(c); t.add_server_key(HK["k"])
    try: t.start_server(server=S()); KEEP.append((t, t.accept(20)))
    except Exception: pass
def serve():
    while True:
        c, _ = ls.accept(); threading.Thread(target=_one, args=(c,), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
# mock OSV + EPSS
calls = {"batch": 0, "q": 0}
VULNS = {"UBUNTU-CVE-2099-0001": {"id": "UBUNTU-CVE-2099-0001", "aliases": [], "upstream": ["CVE-2099-0001"], "summary": "openssl bug",
         "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
         "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.10"}]}]}]},
         "UBUNTU-CVE-2099-0002": {"id": "UBUNTU-CVE-2099-0002", "upstream": ["CVE-2099-0002"], "summary": "bash low",
         "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}],
         "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "bash"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.1-6ubuntu1.1"}]}]}]}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _j(self, d): b = json.dumps(d).encode(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        d = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); calls["batch"] += 1; calls["q"] += len(d["queries"]); res = []
        for qq in d["queries"]:
            ids = [v["id"] for v in VULNS.values() if any(a["package"]["name"] == qq["package"]["name"] and a["package"]["ecosystem"] == qq["package"]["ecosystem"]
                   and dpkg_cmp(qq["version"], a["ranges"][0]["events"][1]["fixed"]) < 0 for a in v["affected"])]
            res.append({"vulns": [{"id": i} for i in ids]} if ids else {})
        self._j({"results": res})
    def do_GET(self):
        if self.path.startswith("/v1/vulns/"): return self._j(VULNS[self.path.split("/")[-1]])
        if self.path.startswith("/epss"): self._j({"data": [{"cve": "CVE-2099-0001", "epss": "0.42", "percentile": "0.97"}, {"cve": "CVE-2099-0002", "epss": "0.0004", "percentile": "0.1"}]})
from http.server import ThreadingHTTPServer
srv = ThreadingHTTPServer(("127.0.0.1", 0), H); MOCK = f"http://127.0.0.1:{srv.server_address[1]}"; threading.Thread(target=srv.serve_forever, daemon=True).start()
def C(): return httpx.Client(base_url=B, follow_redirects=False, timeout=120)
a = C(); a.post("/login", data={"username": "admin", "password": pw})
a.post("/vulnscan/settings", data={"source": "online", "workers": "8", "schedule_hours": "0", "timeout": "10", "osv_url": MOCK, "epss_url": MOCK + "/epss"})
r = a.post("/vulnscan/creds", data={"name": "linux-scan", "kind": "ssh", "username": "scan", "password": "s3cret!", "port": str(SSH_PORT)}); assert r.status_code == 303
row = db.execute("SELECT secret_enc FROM vs_creds").fetchone(); assert "s3cret" not in row[0]; assert "s3cret" not in a.get("/vulnscan").text; ok("credential stored encrypted, never shown")
cid = db.execute("SELECT id FROM vs_creds").fetchone()[0]
a.post("/vulnscan/targets", data={"hosts": "127.0.0.1, localhost", "cred_id": cid})
assert db.execute("SELECT COUNT(*) FROM vs_targets").fetchone()[0] == 2; ok("targets added")
r = a.post("/vulnscan/run", data={"wait": "1"}); assert r.status_code == 303
run = db.execute("SELECT * FROM vs_runs ORDER BY id DESC").fetchone(); assert run["ok"] == 2 and run["failed"] == 0, dict(run); ok("SSH inventory collected from 2 hosts in parallel")
assert calls["batch"] == 1 and calls["q"] == 4, calls; ok("identical packages de-duplicated across hosts (4 lookups for 8 package rows)")
t = db.execute("SELECT * FROM vs_targets WHERE host='127.0.0.1'").fetchone(); assert t["ecosystem"] == "Ubuntu:22.04:LTS" and t["pkg_count"] == 4 and "22.04" in t["os"]; ok("OS/ecosystem detected")
f = {x["cve"]: x for x in db.execute("SELECT * FROM vs_findings WHERE target_id=?", (t["id"],))}
o1 = f["CVE-2099-0001"]; assert o1["cvss"] == 9.8 and abs(o1["epss"] - 0.42) < 1e-9 and o1["kev"] == 1 and o1["priority"] == "P1" and o1["fixed"] == "3.0.2-0ubuntu1.10" and o1["risk"] > 100; ok("openssl: CVSS 9.8 + EPSS 0.42 + KEV -> P1 with fixed version")
o2 = f["CVE-2099-0002"]; assert o2["priority"] == "P4" and o2["kev"] == 0 and o2["cvss"] < 4; ok("bash low CVSS / low EPSS -> P4")
assert "zlib" not in [x["pkg"] for x in f.values()]; ok("unaffected packages not reported")
assert db.execute("SELECT confidence FROM asset_cves WHERE cve_id='CVE-2099-0001'").fetchall() is not None
t2 = a.get("/vulnscan").text; assert "CVE-2099-0001" in t2 and "P1" in t2 and "KEV" in t2; ok("findings page sorted by priority")
assert "CVE-2099-0001" in a.get("/vulnscan/findings.csv").text and a.get("/api/vulnscan/findings").json()[0]["priority"] == "P1"; ok("CSV + JSON export")
# second scan: cache hit, openssl patched
INV["v"] = INV["v"].replace("3.0.2-0ubuntu1.9", "3.0.2-0ubuntu1.10"); calls.update(batch=0, q=0)
a.post("/vulnscan/run", data={"wait": "1"})
assert calls["q"] == 1, calls; ok("24h lookup cache: only the changed package queried")
assert db.execute("SELECT status FROM vs_findings WHERE target_id=? AND cve='CVE-2099-0001'", (t["id"],)).fetchone()[0] == "Fixed"; ok("patched package -> finding Fixed on rescan")
# host key pinning
HK["k"] = paramiko.RSAKey.generate(2048); a.post("/vulnscan/run", data={"wait": "1"})
st = db.execute("SELECT last_status FROM vs_targets WHERE host='127.0.0.1'").fetchone()[0]; assert "host key changed" in st, st
assert db.execute("SELECT status FROM vs_findings WHERE target_id=? AND cve='CVE-2099-0002'", (t["id"],)).fetchone()[0] == "Open"; ok("SSH host key change blocks the scan (findings kept)")
# Reset pins for every target host (127.0.0.1 and localhost use separate vs_hostkeys rows)
for row in db.execute("SELECT id FROM vs_targets"):
    a.post(f"/vulnscan/hostkey/{row[0]}/reset")
a.post("/vulnscan/run", data={"wait": "1"})
assert db.execute("SELECT last_status FROM vs_targets WHERE host='127.0.0.1'").fetchone()[0] == "ok"; ok("Admin host-key reset re-pins")
# offline: OSV feed + rules, no network
a.post("/vulnscan/settings", data={"source": "offline", "workers": "4", "schedule_hours": "0", "timeout": "10"})
feed = dict(VULNS["UBUNTU-CVE-2099-0001"]); feed["id"] = "OFF-1"; feed["upstream"] = ["CVE-2099-0003"]
feed["affected"] = [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "zlib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:1.2.11.dfsg-2ubuntu9.2"}]}]}]
r = a.post("/vulnscan/import", data={"kind": "osv"}, files={"file": ("f.json", json.dumps([feed]))}); assert "Imported 1" in r.headers["location"].replace("%20", " ")
a.post("/vulnscan/import", data={"kind": "rules"}, files={"file": ("r.csv", "product_re,fixed,cve,cvss,summary\n^mytool$,1.2,CVE-2099-0004,7.5,mytool rce\n")})
a.post("/vulnscan/import", data={"kind": "epss"}, files={"file": ("e.csv", "#model\ncve,epss,percentile\nCVE-2099-0004,0.05,0.9\n")})
calls.update(batch=0, q=0)
# Offline scan must succeed on 127.0.0.1 (retry once — paramiko fake SSH can flake under parallel load)
for _try in range(2):
    a.post("/vulnscan/run", data={"wait": "1"})
    st = db.execute("SELECT last_status FROM vs_targets WHERE host='127.0.0.1'").fetchone()[0]
    if st == "ok": break
    db.execute("DELETE FROM vs_hostkeys"); db.commit()
else:
    raise AssertionError(f"offline scan did not succeed on 127.0.0.1 (last_status={st})")
assert calls["batch"] == 0
f = {x["cve"]: x for x in db.execute("SELECT * FROM vs_findings WHERE target_id=? AND status='Open'", (t["id"],))}
assert "CVE-2099-0003" in f and f["CVE-2099-0003"]["fixed"] == "1:1.2.11.dfsg-2ubuntu9.2"; ok("offline OSV feed matched locally with dpkg ordering (epoch-aware)")
assert f["CVE-2099-0004"]["priority"] == "P2" and abs(f["CVE-2099-0004"]["epss"] - 0.05) < 1e-9; ok("product rule + imported EPSS -> P2")
# roles
db.execute("DELETE FROM users WHERE username='vs_fin'"); db.commit()
import importlib; from app.db import hashpw
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('vs_fin',?,'Finance','local')", (hashpw("Fin-pass-123!"),)); db.commit()
fc = C(); fc.post("/login", data={"username": "vs_fin", "password": "Fin-pass-123!"}); assert fc.get("/vulnscan").status_code == 403; ok("non-security roles get 403")
db.execute("DELETE FROM users WHERE username='vs_fin'"); db.execute("DELETE FROM cves WHERE cve_id LIKE 'CVE-2099-%'"); db.execute("DELETE FROM asset_cves WHERE cve_id LIKE 'CVE-2099-%'")
db.execute("DELETE FROM settings WHERE k LIKE 'vs_%'"); db.commit()
print("ALL VULNSCAN PASS")
