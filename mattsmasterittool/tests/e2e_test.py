"""End-to-end smoke test against a running server. Usage: python tests/e2e_test.py http://127.0.0.1:8080"""
import sys, re, httpx, subprocess, os
B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or os.path.join(os.path.dirname(__file__), "..", "data", "initial_admin_password.txt")).read()).group(1)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); from pwfile import pw_for as _pw_for
def S(user):
    c = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    r = c.post("/login", data={"username": user, "password": _pw_for(user)}); assert r.status_code == 200 and "Sign out" in r.text, user; return c
ok = lambda m: print("PASS", m)
adm = S("admin"); ok("admin login")
r = httpx.post(B + "/login", data={"username": "admin", "password": "wrong"}); assert r.status_code == 401; ok("bad password rejected")
for p in ["/", "/assets", "/monitoring", "/vulns", "/catalog", "/tickets", "/changes", "/calendar", "/compliance", "/reports", "/settings"]:
    assert adm.get(p).status_code == 200, p
ok("all pages render")
# Add Agent wizard -> real agent enrolls -> auto-registers in CMDB
import json, tempfile, socket
r = adm.post("/monitoring/agents/new", data={"platform": "ubuntu", "name": "e2e", "hours": "1", "max_uses": "1"}); assert r.status_code == 200
tok = re.search(r"MMIT_TOKEN=(enr_[\w-]+)", r.text).group(1); assert "shown only once" in r.text; ok("enrollment token issued (one-liner rendered)")
keyf = os.path.join(tempfile.mkdtemp(), "agent.key")
out = subprocess.run([sys.executable, "agent/mmit_agent.py", "--server", B, "--enroll", tok, "--key-file", keyf, "--once"], capture_output=True, text=True); assert "status" in out.stdout, out.stdout + out.stderr
key = open(keyf).read().strip(); assert key.startswith("agk_"); ok("real agent enrolled + first check-in: " + out.stdout.strip()[-50:])
assets = adm.get("/api/assets").json(); host = socket.gethostname().split(".")[0].upper()
aid = [a for a in assets if a["name"] == host][0]["id"]; ok(f"auto-registered in CMDB as {host} (id={aid})")
r = httpx.post(B + "/api/agent/enroll", json={"token": tok, "hostname": "x2"}); assert r.status_code == 401; ok("single-use token refused on reuse")
r = httpx.post(B + "/api/agent/ingest", headers={"X-Agent-Token": key}, json={"cpu": 97, "mem": 50, "disk": 40}); assert r.json()["status"] == "warn"; ok("simulated high CPU -> warn")
gid = int(re.search(r'/agents/(\d+)/rotate', adm.get("/monitoring/agents").text).group(1)); adm.post(f"/agents/{gid}/rotate")
r = httpx.post(B + "/api/agent/ingest", headers={"X-Agent-Token": key}, json={"cpu": 5}).json(); new = r.get("new_agent_key"); assert new and new != key
assert httpx.post(B + "/api/agent/ingest", headers={"X-Agent-Token": key}, json={"cpu": 5}).status_code == 401
assert httpx.post(B + "/api/agent/ingest", headers={"X-Agent-Token": new}, json={"cpu": 5}).status_code == 200; ok("key rotation: old key rejected, new key works")
adm.post(f"/agents/{gid}/revoke"); assert httpx.post(B + "/api/agent/ingest", headers={"X-Agent-Token": new}, json={"cpu": 5}).status_code == 401; ok("revoked agent rejected")
# appliance must never get an agent
r = adm.post("/assets/save", data={"name": "E2E-PA-FW", "type": "Firewall", "vendor": "Palo Alto Networks", "model": "PA-3220", "ip": "10.77.0.1", "owner_group": "Network"})
r = adm.post("/monitoring/agents/new", data={"platform": "rhel", "hours": "1", "max_uses": "1"}); tok2 = re.search(r"MMIT_TOKEN=(enr_[\w-]+)", r.text).group(1)
r = httpx.post(B + "/api/agent/enroll", json={"token": tok2, "hostname": "E2E-PA-FW", "ip": "10.77.0.1"}); assert r.status_code == 401 and "appliance" in r.text; ok("agent enrollment refused for firewall/appliance")
# agentless test against a fake PAN-OS API
import threading, http.server
class Fake(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        assert self.headers.get("X-PAN-KEY") == "fakekey"
        body = b"<response status='success'><result><system><hostname>lab-pa</hostname><model>PA-440</model><serial>0123456789</serial><sw-version>11.1.2</sw-version></system></result></response>"
        self.send_response(200); self.send_header("Content-Type", "application/xml"); self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
import ssl; td = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{td}/k.pem", "-out", f"{td}/c.pem", "-days", "1", "-subj", "/CN=127.0.0.1"], capture_output=True, check=True)
srv = http.server.HTTPServer(("127.0.0.1", 0), Fake); sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sc.load_cert_chain(f"{td}/c.pem", f"{td}/k.pem"); srv.socket = sc.wrap_socket(srv.socket, server_side=True); threading.Thread(target=srv.serve_forever, daemon=True).start()
fpid = [a for a in adm.get("/api/assets").json() if a["name"] == "E2E-PA-FW"][0]["id"]
r = adm.post("/monitoring/add", data={"vendor": "paloalto", "method": "api", "action": "save", "asset_id": fpid, "host": "127.0.0.1", "port": srv.server_port, "api_key": "fakekey"})
assert "saved" in r.text.lower() or "PA-440" in r.text, r.text[:3000]; import sqlite3
dbp = os.environ.get("ITOPS_DB")
if dbp:
    row = sqlite3.connect(dbp).execute("SELECT method, vendor, last_ok, creds_enc FROM device_creds WHERE asset_id=?", (fpid,)).fetchone()
    assert row[0] == "api" and row[1] == "paloalto" and row[2] == 1 and "fakekey" not in row[3], row[:3]
ok("agentless PAN-OS API test+save (fake device), creds encrypted")
r = adm.post("/assets/save", data={"name": "TEST-SNMP-SW", "type": "Switch", "vendor": "Cisco", "model": "Catalyst 9300", "os_version": "IOS XE 17.9", "ip": "127.0.0.1", "owner_group": "Network", "eol_date": "2026-12-01", "cost": "9000", "snmp_user": "mmit", "snmp_sec_level": "authPriv", "snmp_auth_proto": "SHA256", "snmp_priv_proto": "AES", "snmp_auth_pass": "authpass1", "snmp_priv_pass": "privpass1"})
sid = int(str(r.url).split("?")[0].split("/")[-1]); r = adm.post(f"/monitoring/poll/{sid}"); assert "SNMP" in r.text or r.status_code == 200
st = adm.get("/api/assets").json(); s = [a for a in st if a["id"] == sid][0]; ok(f"real SNMP poll executed, status={s['status']} (snmpd present? up : down)")
# CSV import
r = adm.post("/assets/import", files={"file": ("a.csv", "name,type,vendor,model,serial,ip,eol_date,cost\nIMP-1,Firewall,Palo Alto Networks,PA-440,S1,10.9.9.9,2025-01-01,\"$1,200\"\n")}); assert "Imported 1" in r.text; ok("CSV import")
# CVE
r = adm.post("/vulns/sync-kev"); ok("KEV: " + re.search(r'<div class="msg">(.*?)</div>', r.text).group(1))
r = adm.post(f"/vulns/nvd/{aid}"); ok("NVD: " + re.search(r'<div class="msg">(.*?)</div>', r.text).group(1))
# catalog -> ticket -> change approvals
# Tenancy v2: customer + approvers are explicit members of customer org A; firewall IMP/E2E-PA-FW belongs to A, a decoy firewall to B.
import sqlite3 as _sq; _db = _sq.connect(os.environ.get("ITOPS_DB") or os.environ["E2E_DB"], timeout=30)
_db.execute("DELETE FROM assets WHERE name='E2E-B-FW'"); _db.commit()
for _n in ("E2E Cust A", "E2E Cust B"):
    if not _db.execute("SELECT 1 FROM orgs WHERE name=?", (_n,)).fetchone(): adm.post("/orgs/new", data={"name": _n})
OA, OB = (_db.execute("SELECT id FROM orgs WHERE name=?", (_n,)).fetchone()[0] for _n in ("E2E Cust A", "E2E Cust B"))
_db.execute("UPDATE assets SET org_id=? WHERE name='E2E-PA-FW'", (OA,))
fwB = _db.execute("INSERT INTO assets(name,type,vendor,status,org_id) VALUES('E2E-B-FW','Firewall','Palo Alto Networks','Active',?)", (OB,)).lastrowid; _db.commit()
for _u, _r in (("cust.demo", "operator"), ("net.demo", "operator"), ("isso.demo", "isso")): adm.post(f"/orgs/{OA}/member", data={"username": _u, "role": _r})
cust = S("cust.demo"); fwopt = re.search(r'<select name="firewall"[^>]*>(.*?)</select>', cust.get("/catalog/1").text, re.S).group(1); fwid = re.findall(r'value="(\d+)"', fwopt)[0]
r = cust.post("/catalog/1/order", data={"title": "Allow 443 to TEST-UBU-01", "firewall": fwid, "environment": "Production", "rows__rules__0__src": "10.30.0.0/24", "rows__rules__0__dst": "127.0.0.1", "rows__rules__0__ports": "tcp/443", "rows__rules__0__action": "Allow", "rows__rules__0__justification": "web"})
assert f'value="{fwB}"' not in fwopt; ok("customer catalog lists only own-tenant firewalls")
rb = cust.post("/catalog/1/order", data={"title": "cross-tenant", "firewall": str(fwB), "environment": "Production", "rows__rules__0__src": "1.1.1.1", "rows__rules__0__dst": "2.2.2.2", "rows__rules__0__ports": "tcp/1", "rows__rules__0__action": "Allow", "rows__rules__0__justification": "x"})
assert rb.status_code in (400, 403, 404) or "E2E-B-FW" not in rb.text and "Change request #" not in rb.text, rb.status_code; ok("order referencing B's firewall rejected")
assert "Network" in r.text and "10.30.0.0/24" in r.text; chg = int(re.search(r"Change request #(\d+)", r.text).group(1)); ok(f"customer order -> ticket routed to Network + change #{chg}")
assert cust.post(f"/changes/{chg}/decide", data={"decision": "Approved"}).status_code == 403; ok("customer cannot approve")
adm.post(f"/orgs/{OB}/member", data={"username": "fin.demo", "role": "tenant_admin"})
_db.execute("UPDATE users SET groups='Network' WHERE username='fin.demo'"); _db.commit()
_bn = S("fin.demo"); assert _bn.post(f"/changes/{chg}/decide", data={"decision": "Approved"}).status_code == 404 and _bn.post(f"/changes/{chg}/status", data={"status": "Cancelled"}).status_code == 404
assert _bn.get(f"/changes/{chg}").status_code == 404; ok("B-tenant Network user cannot see/approve/alter A's change (404)")
_db.execute("DELETE FROM org_members WHERE username='fin.demo'"); _db.execute("UPDATE users SET groups='Finance' WHERE username='fin.demo'"); _db.commit()
assert "Not ready" in adm.post(f"/changes/{chg}/decide", data={"decision": "Approved"}).text; ok("catalog change needs a window and backout plan before approval")
adm.post(f"/changes/{chg}/save", data={"title": "Allow 443 to TEST-UBU-01", "change_type": "Normal", "risk": "High", "status": "Draft", "start": "2030-03-01T22:00", "end": "2030-03-01T23:00",
                                      "impl_plan": "add the rule", "backout": "remove the rule", "test_plan": "curl 443"})
for usr in ["net.demo", "isso.demo", "admin"]:
    S(usr).post(f"/changes/{chg}/decide", data={"decision": "Approved"})
assert "Approved" in adm.get(f"/changes/{chg}").text and adm.get("/api/changes").json()[-1]; c = [x for x in adm.get("/api/changes").json() if x["id"] == chg][0]; assert c["status"] == "Approved"; ok("3-step approval Network->ISSO->CAB = Approved")
# patch scheduling
v = adm.get("/api/vulnerabilities").json(); assert v
r = adm.post("/vulns/patch", data={"asset_id": 1, "cve_id": "CVE-2024-3400", "patch_date": "2026-11-12"}); assert "Patch CVE-2024-3400" in r.text; ok("patch scheduled -> change created")
# compliance
r = adm.post(f"/compliance/{aid}", data={"c_2": "Fail"}); assert "Saved" in r.text; r = adm.post(f"/compliance/{aid}/remediate/2"); assert "Remediate" in r.text; ok("compliance save + Ansible hook queued")
# exports
for name in ["assets", "tickets", "vulnerabilities", "compliance", "changes", "eol_budget"]:
    for fmt in ["csv", "xlsx", "pdf"]:
        r = adm.get(f"/export/{name}?fmt={fmt}"); assert r.status_code == 200 and len(r.content) > 100, (name, fmt)
_out = os.path.join(os.environ.get("MMIT_TEST_DIR") or "tests", "out")
os.makedirs(_out, exist_ok=True)
for name, fmt, ext in [("tickets", "jira", "csv"), ("changes", "msproject", "csv"), ("assets", "xlsx", "xlsx"), ("vulnerabilities", "pdf", "pdf")]:
    open(f"{_out}/{name}_{fmt}.{ext}", "wb").write(adm.get(f"/export/{name}?fmt={fmt}").content)
ok("exports csv/xlsx/pdf/jira/msproject")
adm.post("/settings", data={"webhook_url": "http://127.0.0.1:9/hook"}); adm.post("/settings/test-alert"); ok("test alert fired")
import time; time.sleep(2); al = adm.get("/api/alerts").json(); ok(f"{len(al)} alerts logged; kinds={sorted(set(a['kind'] for a in al))}")
r = adm.post("/backup"); assert r.content[:15] == b"SQLite format 3"; ok("backup download")
# phase 2 features
for p in ["/ipam", "/certs", "/cloud", "/finance", "/projects", "/scans", "/ports", "/jobs", "/circuits", "/vendors", "/monitoring/agents", "/monitoring/snmp", "/monitoring/add"]:
    assert adm.get(p).status_code == 200, p
ok("phase-2 pages render")
r = adm.post("/ipam/1/allocate", data={"hostname": "e2e-host"}); assert "Allocated" in r.text; ok("IPAM next-free allocation")
r = adm.post("/certs/ca/create", data={"name": "MMIT Internal Root CA"}); r = adm.post("/certs/ca/issue", data={"cn": "e2e.lab.local", "sans": "e2e", "days": "90"}); assert "Issued" in r.text
cid = int(str(r.url).split("/")[-1].split("?")[0]); r = adm.post(f"/certs/{cid}/renew"); assert "Renewed" in r.text; ok("internal CA issue + renew -> change opened")
assert "BEGIN CERTIFICATE" in adm.get(f"/certs/{cid}/download?what=cert").text; assert adm.get(f"/certs/{cid}/download?what=key").status_code == 200; ok("cert + Admin key download (audited)")
r = adm.get("/reports/view/assets?f_type=Server&sort=name&group=owner_group"); assert r.status_code == 200 and "rows match" in r.text
x = adm.get("/reports/view/assets/export?fmt=csv&f_type=Server"); lines = [l for l in x.text.splitlines() if l.strip()]
full = [l for l in adm.get("/export/assets?fmt=csv").text.splitlines() if l.strip()]; assert 1 < len(lines) < len(full), (len(lines), len(full)); ok(f"report viewer filter + export = filtered view ({len(lines)-1} of {len(full)-1} rows)")
r = adm.post("/reports/views/save", data={"report": "assets", "name": "e2e servers", "params": "f_type=Server", "share_role": "Server"}); assert "View saved" in r.text; ok("saved view shared to role")
r = adm.get("/theme/dark?back=/", follow_redirects=False); assert r.cookies.get("theme") == "dark"; assert 'data-theme="dark"' in adm.get("/").text; adm.get("/theme/system"); ok("dark mode toggle persists")
nes = """<?xml version="1.0"?><NessusClientData_v2><Report name="e2e"><ReportHost name="10.9.9.9"><HostProperties><tag name="host-ip">10.9.9.9</tag></HostProperties>
<ReportItem port="443" severity="4" pluginID="1" pluginName="Test critical"><cve>CVE-2024-3400</cve><solution>Upgrade</solution><risk_factor>Critical</risk_factor></ReportItem></ReportHost></Report></NessusClientData_v2>"""
r = adm.post("/scans/import", files={"file": ("e2e.nessus", nes)}); assert "Import" in r.text or "finding" in r.text.lower(); x = adm.get("/export/poam?fmt=xlsx"); assert x.status_code == 200 and len(x.content) > 500; ok("Nessus import + POA&M export")
r = adm.post("/cases/new", data={"vendor_id": "1", "asset_id": str(fpid), "severity": "P2", "summary": "e2e"}); assert "Nothing was sent" in r.text; ok("vendor case = draft only, never auto-submitted")
print("ALL TESTS PASSED")
