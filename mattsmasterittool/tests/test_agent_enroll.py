"""Agent enrollment: generated install commands are valid shell, agent sends an honest User-Agent and explains failures
(401 token / Cloudflare 1010 403 / unreachable) without echoing the token, enroll() success/invalid/expired/used, enrolled asset unowned (global-admin)."""
import os, sys, tempfile, shlex, json, threading, http.server, datetime as dt
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "agent"))
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-enroll-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
def ok(m): print("PASS", m)
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    if "vrf" not in {r[1] for r in c.execute("PRAGMA table_info(subnets)")}: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)", ("admin", hashpw("AdminPass1234!"), "A", "a@e", "Admin"))
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import tenancy as ten, licenses as lic
ten.migrate(); lic.migrate(); lic.migrate()
import app.main  # noqa
from app import main_p2 as M
for plat in ("ubuntu", "rhel", "macos"):
    for ins in (True, False):
        cmd = M.install_cmds("https://mmit.example", "enr_TESTTOKEN", plat, ins)[0][1]
        curl = shlex.split(cmd.split("|")[0]); assert curl[:2] == ["curl", "-fsSL"] and (("-k" in curl) == ins) and not any(a.startswith("-fsSL-") for a in curl), cmd
api = M.install_cmds("https://mmit.example", "enr_T", "api", True); assert all(shlex.split(c)[1:3] == ["-s", "-k"] for _, c in api[:2]), api
ok("generated curl commands: '-fsSL -k' / '-s -k' as separate options (was '-fsSL-k')")
import mmit_agent as A
SEEN = {}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        SEEN["ua"] = self.headers.get("User-Agent"); n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n)
        if self.path == "/cf": self.send_response(403); self.send_header("Server", "cloudflare"); self.end_headers(); self.wfile.write(b"error code: 1010"); return
        if self.path == "/api/agent/enroll": self.send_response(401); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b'{"detail":"enrollment token expired"}'); return
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start(); base = f"http://127.0.0.1:{srv.server_port}"
A.post(base, "/ok", {}, None); assert SEEN["ua"].startswith("Python-urllib/"); ok("agent client identification unchanged (no header change to get past proxies)")
try: A.post(base, "/cf", {}, None); raise AssertionError
except A.AgentHTTPError as e: m = A.explain(base, e); assert "Blocked by a proxy/CDN" in m and "1010" in m and "proxy administrator" in m; ok("Cloudflare 403/1010 explained as proxy block before MMIT")
sys.argv = ["x", "--server", base, "--enroll", "enr_SECRET_TOKEN", "--key-file", os.path.join(tempfile.mkdtemp(), "k"), "--once"]
try: A.main(); raise AssertionError
except SystemExit as e: m = str(e); assert "MMIT rejected the enrollment: enrollment token expired" in m and "Traceback" not in m and "enr_SECRET_TOKEN" not in m; ok("401 -> one-line actionable message, no traceback, token not echoed")
sys.argv[2] = "http://127.0.0.1:1"
try: A.main(); raise AssertionError
except SystemExit as e: assert "Cannot reach" in str(e); ok("unreachable server explained")
srv.shutdown()
# copy button copies the exact <pre> command
src = open(os.path.join(ROOT, "app", "templates", "agent_cmds.html")).read()
assert '<pre>{{cmd}}</pre>' in src and "querySelector('pre').innerText" in open(os.path.join(ROOT, "app", "templates", "base.html")).read(); ok("copy button copies the rendered <pre> command verbatim")
# server-side enroll()
from app.db import q, ex, conn
from app import agents as G
G_eid, tok = G.new_enrollment("t", "ubuntu", "admin", 24, 1, None, None)
r, err = G.enroll(tok, {"hostname": "enr-host-1", "ip": "198.51.100.7", "platform": "ubuntu"}, "198.51.100.7"); assert r and not err and r["agent_key"].startswith("agk_")
a = q("SELECT org_id FROM assets WHERE id=?", (r["asset_id"],), one=True); assert a and a["org_id"] is None; ok("valid token enrolls once; new asset unowned (global-admin only, no tenant leak)")
assert G.enroll(tok, {"hostname": "enr-host-2"}, "x")[1] == "enrollment token used"; ok("single-use token: second use refused")
assert G.enroll("enr_bogus", {}, "x")[1] == "invalid enrollment token"; ok("unknown token refused")
e2, t2 = G.new_enrollment("t2", "ubuntu", "admin", 24, 1, None, None); ex("UPDATE agent_enrollments SET expires=? WHERE id=?", (str(dt.datetime.now() - dt.timedelta(hours=1)), e2))
assert G.enroll(t2, {"hostname": "h3"}, "x")[1] == "enrollment token expired"; ok("expired token refused")
print("ALL AGENT ENROLL PASS")
