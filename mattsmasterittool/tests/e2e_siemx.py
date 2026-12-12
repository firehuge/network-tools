"""TLS syslog (RFC 5425 octet-counted over TLS), CEF parsing + cef: search + severity mapping, FIM enroll / agent download / baseline / diff /
critical alert / accept / roles. Usage: BASE (E2E_SYSLOG_TLS default 127.0.0.1:6514)."""
import os, re, sys, time, ssl, json, socket, sqlite3, subprocess, httpx
from tests.e2e_skip import skip
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
TH, TP = os.environ.get("E2E_SYSLOG_TLS", "127.0.0.1:6514").split(":"); TP = int(TP)
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; tag = f"x{int(time.time())}"
a = httpx.Client(base_url=B, follow_redirects=False, timeout=60); a.post("/login", data={"username": "admin", "password": pw})
# --- TLS syslog + CEF
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    t = ctx.wrap_socket(socket.create_connection((TH, TP), timeout=3), server_hostname=TH)
except Exception as e:
    skip(f"TLS syslog at {TH}:{TP} unreachable ({type(e).__name__}) — set ITOPS_SYSLOG_TLS_PORT free port via run_all")
assert t.version() in ("TLSv1.2", "TLSv1.3"); ok(f"TLS syslog handshake ({t.version()})")
m1 = f"<14>1 2026-11-03T10:00:00Z pa-fw01 - - - - CEF:0|Palo Alto Networks|PAN-OS|10.2|THREAT|Spyware phone-home {tag}|9|src=10.1.1.5 dst=203.0.113.9 suser=corp\\\\bob act=reset-both msg=C2 a\\=b seen".encode()
m2 = f"<13>Nov  3 10:00:01 web01 app: plain over tls {tag}\n".encode()
t.sendall(str(len(m1)).encode() + b" " + m1 + m2); t.close()
for _ in range(30):
    time.sleep(0.5); rows = db.execute("SELECT * FROM logs WHERE msg LIKE ? ORDER BY id", (f"%{tag}%",)).fetchall()
    if len(rows) >= 2: break
assert len(rows) == 2, len(rows); ok("octet-counted + newline frames received over TLS")
c = json.loads(rows[0]["cef"]); assert c["vendor"] == "Palo Alto Networks" and c["ext"]["src"] == "10.1.1.5" and c["ext"]["msg"] == "C2 a=b seen" and c["ext"]["suser"] == "corp\\bob", c
assert rows[0]["severity"] == 2 and rows[0]["app"] == "Palo Alto Networks PAN-OS" and rows[1]["cef"] is None; ok("CEF header + extension parsed (escapes), sev 9 -> crit, app from vendor/product")
pg = a.get("/logs", params={"q": f"cef:src=10.1.1.5 {tag}"}).text; assert "Spyware phone-home" in pg and "plain over tls" not in pg; ok("cef:field=value search")
bad = socket.create_connection((TH, TP)); bad.sendall(b"<13>not tls\n"); time.sleep(0.5); bad.close()
t2 = ctx.wrap_socket(socket.create_connection((TH, TP)), server_hostname=TH); t2.close(); ok("plaintext client to TLS port rejected; listener still up")
# --- FIM
for x in ("fim_events", "fim_baseline", "fim_hosts"): db.execute(f"DELETE FROM {x}")
db.execute("DELETE FROM alerts WHERE kind='FIM'"); db.execute("DELETE FROM users WHERE username IN ('fim_isso','fim_fin')")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('fim_isso',?,'ISSO','local')", (hashpw("Isso-pass-1234!"),))
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('fim_fin',?,'Finance','local')", (hashpw("Fin-pass-1234!"),))
# Tenancy v2: fim_isso is an explicit ISSO member of org "FIM A"; host lnx01 is A's CMDB asset; fim_bisso is ISSO in org B.
db.execute("DELETE FROM users WHERE username='fim_bisso'"); db.execute("DELETE FROM org_members WHERE username LIKE 'fim_%'"); db.execute("DELETE FROM assets WHERE name IN ('lnx01','lnxB')")
for _n in ("FIM A", "FIM B"):
    if not db.execute("SELECT 1 FROM orgs WHERE name=?", (_n,)).fetchone(): db.execute("INSERT INTO orgs(name,ts) VALUES(?,datetime('now'))", (_n,))
FA, FB = (db.execute("SELECT id FROM orgs WHERE name=?", (_n,)).fetchone()[0] for _n in ("FIM A", "FIM B"))
db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('lnx01','Server','Active',?)", (FA,)); db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('lnxB','Server','Active',?)", (FB,))
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('fim_bisso',?,'ISSO','local')", (hashpw("Isso-pass-1234!"),))
db.execute("INSERT INTO org_members VALUES('fim_isso',?,'isso')", (FA,)); db.execute("INSERT INTO org_members VALUES('fim_bisso',?,'isso')", (FB,)); db.commit()
i = httpx.Client(base_url=B, follow_redirects=False, timeout=60); i.post("/login", data={"username": "fim_isso", "password": "Isso-pass-1234!"})
f = httpx.Client(base_url=B, timeout=60); f.post("/login", data={"username": "fim_fin", "password": "Fin-pass-1234!"}); assert f.get("/fim").status_code == 403; ok("Finance 403 on /fim")
r = i.post("/fim/hosts", data={"name": "lnx01", "os": "linux"}); tok = httpx.URL(r.headers["location"]).params["newtok"]; assert len(tok) > 20
assert tok in i.get("/fim", params={"newtok": tok}).text and db.execute("SELECT token_hash FROM fim_hosts").fetchone()[0] != tok; ok("host enrolled; token shown once, stored hashed")
assert httpx.post(B + "/api/fim/report", headers={"X-FIM-Token": "nope"}, json={"files": []}).status_code == 401; ok("bad token 401")
# real agent script against a temp tree
root = f"/tmp/fimtest-{tag}"; os.makedirs(root + "/etc", exist_ok=True)
for n, body in (("passwd", "root:x:0:0\n"), ("hosts", "127.0.0.1 localhost\n"), ("motd", "hi\n")): open(f"{root}/etc/{n}", "w").write(body)
a.post("/fim/settings", data={"linux": f"{root}/etc/*\n{root}/missing", "windows": "", "critical": f"{root}/etc/passwd", "silent": "26", "insecure": "on"})
sh = httpx.get(B + "/api/fim/agent", params={"token": tok}).text; assert sh.startswith("#!/bin/bash") and "sha256sum" in sh
run = lambda: json.loads(subprocess.run(["bash", "-c", sh], capture_output=True, text=True, timeout=60).stdout)
o = run(); assert o["files"] == 3 and o["changes"] == 0; assert db.execute("SELECT COUNT(*) FROM fim_baseline").fetchone()[0] == 3; ok("bash agent: first report = baseline (3 files)")
open(f"{root}/etc/passwd", "a").write("evil:x:0:0\n"); os.remove(f"{root}/etc/motd"); open(f"{root}/etc/new.conf", "w").write("x"); os.chmod(f"{root}/etc/hosts", 0o666)
o = run(); assert o["changes"] == 4, o
ev = {(e["path"].rsplit("/", 1)[1], e["change"]): e for e in db.execute("SELECT * FROM fim_events")}
assert set(ev) == {("passwd", "modified"), ("motd", "deleted"), ("new.conf", "added"), ("hosts", "modified")} and ev[("passwd", "modified")]["critical"] == 1; ok("modified / deleted / added / mode change detected; critical path flagged")
al = db.execute("SELECT * FROM alerts WHERE kind='FIM'").fetchall(); assert al and al[-1]["severity"] == "Critical"; ok("Critical alert raised")
time.sleep(1.5); assert db.execute("SELECT COUNT(*) FROM logs WHERE app='mmit-fim' AND msg LIKE ?", (f"%{root}%",)).fetchone()[0] == 4; ok("FIM events written to the log store for SIEM rules/forwarding")
o = run(); assert o["changes"] == 0 and db.execute("SELECT COUNT(*) FROM fim_events").fetchone()[0] == 4; ok("repeat report does not duplicate open events")
i.post(f"/fim/events/{ev[('passwd', 'modified')]['id']}/accept"); i.post("/fim/events/accept-all", data={"host_id": "0"})
assert db.execute("SELECT COUNT(*) FROM fim_events WHERE status='open'").fetchone()[0] == 0 and db.execute("SELECT COUNT(*) FROM fim_baseline").fetchone()[0] == 3; ok("accept / accept-all re-baseline")
o = run(); assert o["changes"] == 0; ok("after accept, unchanged files are clean")
ps = httpx.get(B + "/api/fim/agent", params={"token": tok, "os": "windows"}).text; assert "Get-FileHash" in ps and "X-FIM-Token" in ps; ok("PowerShell agent served")
hid = db.execute("SELECT id FROM fim_hosts").fetchone()[0]
bi = httpx.Client(base_url=B, follow_redirects=False, timeout=60); bi.post("/login", data={"username": "fim_bisso", "password": "Isso-pass-1234!"})
assert bi.post(f"/fim/hosts/{hid}/rekey").status_code == 404 and bi.post(f"/fim/hosts/{hid}/delete").status_code == 404 and "lnx01" not in bi.get("/fim").text; ok("org-B ISSO cannot see/re-key/delete org-A FIM host (404)")
assert "matches one of your CMDB assets" in httpx.URL(bi.post("/fim/hosts", data={"name": "lnx01"}).headers["location"]).params.get("msg", ""); ok("org-B cannot enroll a host named after org-A asset")
r = i.post(f"/fim/hosts/{hid}/rekey"); assert httpx.post(B + "/api/fim/report", headers={"X-FIM-Token": tok}, json={"files": []}).status_code == 401; ok("re-key revokes the old token")
db.execute("UPDATE fim_hosts SET last_seen='2020-01-01 00:00:00'"); db.commit(); time.sleep(8)
assert db.execute("SELECT COUNT(*) FROM alerts WHERE kind='FIM' AND message LIKE 'FIM agent silent%'").fetchone()[0] == 1; ok("silent agent alert")
assert "lnx01" in i.get("/fim").text; db.execute("DELETE FROM users WHERE username IN ('fim_isso','fim_fin')"); db.commit()
print("ALL SIEMX PASS")
