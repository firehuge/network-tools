"""Webhook emit subtree filter: parent hook receives child events; sibling skipped; int coerce."""
import os, sys, tempfile, json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
TD = tempfile.mkdtemp(prefix="mmit-wh-emit-")
DB = os.path.join(TD, "itops.db")
os.environ["ITOPS_DB"] = DB
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_BOOTSTRAP_PLATFORM_ADMIN", None)

from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    cols = {r[1] for r in c.execute("PRAGMA table_info(subnets)")}
    if "vrf" not in cols: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",
   ("admin", hashpw("AdminPass1234!"), "Platform Admin", "admin@example.mil", "Admin"))
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import tenancy as ten
from app import cloud
ten.migrate()

ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("WhParent", None, now()))
op = q("SELECT id FROM orgs WHERE name='WhParent'", one=True)["id"]
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("WhChild", op, now()))
ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("WhSib", None, now()))
oc = q("SELECT id FROM orgs WHERE name='WhChild'", one=True)["id"]
osib = q("SELECT id FROM orgs WHERE name='WhSib'", one=True)["id"]

got = []
class Hd(BaseHTTPRequestHandler):
    def do_POST(self):
        got.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 0), Hd)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

sec = "whsec_test_secret_value"
ex("INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(?,?,?,?,1,?,?)",
   (op, f"http://127.0.0.1:{port}/h", cloud.enc({"s": sec}), "*", "admin", now()))

def ok(m): print("PASS", m)

n = len(got)
ten.emit("alert.TEST", {"x": 1}, org_id=osib, sync=True)
assert len(got) == n; ok("sibling org event not delivered to parent hook")
ten.emit("alert.TEST", {"x": 1}, org_id=str(oc), sync=True)  # string coerce
assert len(got) == n + 1 and json.loads(got[-1])["event"] == "alert.TEST"
assert json.loads(got[-1])["org_id"] == oc; ok("child org event delivered; org_id int in payload")
ten.emit("alert.TEST", {"x": 1}, org_id=op, sync=True)
assert len(got) == n + 2; ok("parent org event delivered to own hook")
srv.shutdown()
print("ALL PASS test_webhook_emit_scope")
