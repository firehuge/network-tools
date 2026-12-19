import json, os, pathlib, re, sys, tempfile

TMP = tempfile.mkdtemp(prefix="mmit-mobile-pwa-")
os.environ["ITOPS_DB"] = os.path.join(TMP, "itops.db")
os.environ["DATA_DIR"] = TMP
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER"): os.environ[k] = "0"
os.environ.pop("MMIT_DEMO_MODE", None)
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
import app.main as M

M.init()
from app.db import ex, hashpw

PW = "MobileAdmin!2026#Test"
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("mob_admin", hashpw(PW), "Admin", "admin@example.test", "Admin", 1))

def ok(msg):
    print("PASS", msg)

def login(c):
    tok = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', c.get("/login").text)
    return c.post("/login", data={"username": "mob_admin", "password": PW, **({"csrf_token": tok.group(1)} if tok else {})}, follow_redirects=False)

with TestClient(M.app) as c:
    # 1. PWA manifest & self-hosted PNG icons
    r = c.get("/static/manifest.webmanifest")
    assert r.status_code == 200, r.status_code
    mf = json.loads(r.text)
    assert mf["display"] == "standalone" and mf["start_url"] == "/"
    assert len(mf["icons"]) >= 2
    for ic in mf["icons"]:
        ir = c.get(ic["src"])
        assert ir.status_code == 200 and ir.content.startswith(b"\x89PNG\r\n\x1a\n"), ic
    ar = c.get("/static/apple-touch-icon.png")
    assert ar.status_code == 200 and ar.content.startswith(b"\x89PNG\r\n\x1a\n")
    ok("manifest.webmanifest and self-hosted PNG icons serve 200 with valid PNG headers")

    # 2. Login page: PWA links and viewport-fit, autofocus kept on lg_user, no hosted-demo card
    lr = c.get("/login")
    assert lr.status_code == 200
    assert 'rel="manifest" href="/static/manifest.webmanifest"' in lr.text
    assert 'rel="apple-touch-icon" href="/static/apple-touch-icon.png"' in lr.text
    assert "viewport-fit=cover" in lr.text and 'name="theme-color"' in lr.text
    m_lg = re.search(r'<input id="lg_user"[^>]*>', lr.text)
    assert m_lg and "autofocus" in m_lg.group(0), m_lg.group(0) if m_lg else "missing"
    assert 'id="demo_answer"' not in lr.text and "demo-card" not in lr.text
    ok("/login includes PWA manifest/icon tags, viewport-fit=cover and theme-color, and keeps autofocus on lg_user")

    # 3. Authenticated shell: mobile search button & drawer backdrop
    r = login(c)
    assert r.status_code == 303, r.status_code
    hr = c.get("/")
    assert hr.status_code == 200
    assert 'id="msearchbtn"' in hr.text and 'data-palette-open' in hr.text
    assert 'class="nav-backdrop noprint"' in hr.text
    assert "demo-banner" not in hr.text
    ok("authenticated shell renders mobile search palette button and drawer backdrop")

css = (ROOT / "app/static/mmit.css").read_text()
assert ".nav-backdrop" in css and ".msearch" in css and "overflow-x:clip" in css
ok("mmit.css carries the mobile drawer backdrop, mobile search and overflow rules")

import shutil
shutil.rmtree(TMP, ignore_errors=True)
print("ALL MOBILE & PWA CHECKS PASSED")
