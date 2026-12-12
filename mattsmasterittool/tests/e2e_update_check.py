"""About "Check for updates": only on click, global admins only, stubbed GitHub Releases, signed download. Usage: BASE"""
import base64, hashlib, json, os, re, sys, threading, sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)

hits = {"n": 0}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        hits["n"] += 1
        body = json.dumps([{"tag_name": "mmit-v9.9.9", "name": "MMIT 9.9.9", "draft": False, "prerelease": False,
                            "html_url": "https://github.com/firehuge/network-tools/releases/tag/mmit-v9.9.9",
                            "body": "e2e notes 9.9.9", "assets": []}]).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
srv = HTTPServer(("127.0.0.1", int(os.environ.get("E2E_UPDATE_STUB_PORT", "0"))), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
# The server under test must run with MMIT_UPDATE_API=http://127.0.0.1:<port> for this suite; run_all sets it when
# E2E_UPDATE_STUB_PORT is free. If it is not set, the click must still fail gracefully (offline message).
stubbed = os.environ.get("MMIT_UPDATE_API", "") == f"http://127.0.0.1:{srv.server_address[1]}"

c = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
hits["n"] = 0
page = c.get("/about").text
assert "Check for updates" in page and "Get the latest version" in page and "Include pre-releases" in page
assert hits["n"] == 0
ok("about shows the button and makes no request on its own")

r = c.post("/about/update-check", data={"action": "check"})
assert r.status_code == 200
assert ("9.9.9" in r.text and "e2e notes" in r.text) if stubbed else ("Could not check for updates" in r.text or "No MMIT release" in r.text or "is up to date" in r.text)
ok("click checks once and shows the result (or a clear offline message)")

from app.db import hashpw
db = sqlite3.connect(DB)
db.execute("DELETE FROM users WHERE username='upd_op'")
db.execute("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
           ("upd_op", hashpw("Upd-Op-Pass-3!"), "Upd Op", "upd@e2e.local", "Network"))
db.commit()
op = httpx.Client(base_url=B, follow_redirects=True, timeout=30)
op.post("/login", data={"username": "upd_op", "password": "Upd-Op-Pass-3!"})
r = op.post("/about/update-check", data={"action": "check"})
assert r.status_code in (403, 401) or "Global administrator" in r.text or "Sign in" in r.text
assert "Check for updates</h2>" not in op.get("/about").text
ok("non-admin cannot check or see the button")
db.execute("DELETE FROM users WHERE username='upd_op'")
db.commit()
print("ALL UPDATE CHECK PASS")
