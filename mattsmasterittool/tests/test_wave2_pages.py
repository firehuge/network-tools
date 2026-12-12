"""Wave 2 pages render for staff: dashboard scan badge, grouped findings + progress, guided change form, About scan OS list."""
import os, sys, tempfile, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
with TestClient(app, raise_server_exceptions=True) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('t1',?,'T','t@x.invalid','Admin,Server',1)", (hashpw("Pw-12345678!x"),))
    t = c.get("/login").text; tok = re.search(r'name="csrf_token" value="([^"]+)"', t)
    r = c.post("/login", data={"username": "t1", "password": "Pw-12345678!x", **({"csrf_token": tok.group(1)} if tok else {})}); print("login", r.status_code, "Sign out" in r.text)
    checks = {"/": ["Scheduled scans: Off"], "/vulnscan": ["Fix available, by package", "Scheduled scans: <b>Off</b>"], "/vulnscan?view=all": ["<th>CVE</th>"],
              "/changes/new": ["Ready for approval?", "Save as draft", "Use next hour as the window"], "/about": ["Fedora (dnf advisories)"]}
    for p, needles in checks.items():
        r = c.get(p); assert r.status_code == 200, (p, r.status_code)
        for n in needles: assert n in r.text, (p, n)
        print("PASS", p, "renders with", needles)
    assert c.get("/vulnscan/progress").json() == {"running": False}
    print("ALL WAVE2 PAGES PASS")
