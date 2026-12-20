import json, os, pathlib, re, sys, tempfile

TMP = tempfile.mkdtemp(prefix="mmit-mobile-pwa-")
os.environ["ITOPS_DB"] = os.path.join(TMP, "itops.db")
os.environ["MMIT_DEMO_MODE"] = "1"
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
import app.main as M

M.init()
from app.db import ex, hashpw
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("admin", hashpw("DemoPass!2026#Test"), "Admin", "admin@example.test", "Admin", 1))

def ok(msg):
    print("PASS", msg)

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

    # 2. Demo login page: PWA links, numeric keypad, no autofocus stealing focus from demo card
    lr = c.get("/login")
    assert lr.status_code == 200
    assert 'rel="manifest" href="/static/manifest.webmanifest"' in lr.text
    assert 'rel="apple-touch-icon" href="/static/apple-touch-icon.png"' in lr.text
    assert "viewport-fit=cover" in lr.text
    assert 'id="demo_answer"' in lr.text and 'inputmode="numeric"' in lr.text and 'pattern="[0-9]*"' in lr.text
    m_lg = re.search(r'<input id="lg_user"[^>]*>', lr.text)
    assert m_lg and "autofocus" not in m_lg.group(0), m_lg.group(0) if m_lg else "missing"
    ok("/login in demo mode includes PWA tags, numeric keypad hints, and omits autofocus on lg_user")

    # 3. Enter demo and verify mobile search button & drawer backdrop in authenticated shell
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', lr.text).group(1)
    dtok = re.search(r'name="demo_token" value="([^"]+)"', lr.text).group(1)
    qm = re.search(r'Quick check:[^0-9]*(\d+)\s*([+\-\u2212])\s*(\d+)', lr.text)
    a, op, b = int(qm.group(1)), qm.group(2), int(qm.group(3))
    ans = str(a + b if op == "+" else a - b)
    er = c.post("/demo/enter", data={"csrf_token": csrf, "demo_token": dtok, "demo_answer": ans}, follow_redirects=False)
    assert er.status_code == 303, er.status_code
    hr = c.get("/")
    assert hr.status_code == 200
    assert 'id="msearchbtn"' in hr.text and 'data-palette-open' in hr.text
    assert 'class="nav-backdrop noprint"' in hr.text
    ok("authenticated shell renders mobile search palette button and drawer backdrop")

# 4. Normal mode: lg_user keeps autofocus
os.environ["MMIT_DEMO_MODE"] = "0"
with TestClient(M.app) as c:
    lr = c.get("/login")
    m_lg = re.search(r'<input id="lg_user"[^>]*>', lr.text)
    assert m_lg and "autofocus" in m_lg.group(0), m_lg.group(0) if m_lg else "missing"
    ok("/login in normal mode preserves autofocus on lg_user")

import shutil
shutil.rmtree(TMP, ignore_errors=True)
print("ALL MOBILE & PWA CHECKS PASSED")
