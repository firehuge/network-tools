"""Tests for ANSI/EIA-748 Earned Value Management (EVM) and Post-Award 30/60/90-Day Transition-In on kcontracts."""
import os, sys, tempfile, pathlib

D = tempfile.mkdtemp()
os.environ.setdefault("ITOPS_DB", D + "/t.db")
os.environ.setdefault("DATA_DIR", D)
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ.setdefault(_k, "0")
ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn


def test_compute_evm_math_and_status():
    from app.p4.kcontracts import compute_evm

    # Green: CPI=1.0, SPI=1.0
    g = compute_evm(bac=1000000, pv=400000, ev=400000, ac=400000)
    assert g["cv"] == 0.0 and g["sv"] == 0.0
    assert g["cpi"] == 1.0 and g["spi"] == 1.0
    assert g["eac"] == 1000000.0 and g["etc"] == 600000.0 and g["vac"] == 0.0
    assert g["tcpi"] == 1.0 and g["status"] == "green"

    # Yellow: CPI ~0.92, SPI ~0.95
    y = compute_evm(bac=1000000, pv=500000, ev=475000, ac=516304.35)
    assert 0.90 <= y["cpi"] < 0.95
    assert y["status"] == "yellow"

    # Red: CPI < 0.90
    r = compute_evm(bac=1000000, pv=500000, ev=400000, ac=500000)
    assert r["cpi"] == 0.8 and r["spi"] == 0.8
    assert r["cv"] == -100000.0 and r["sv"] == -100000.0
    assert r["eac"] == 1250000.0 and r["vac"] == -250000.0
    assert r["status"] == "red"

    # Zero-division safety
    z = compute_evm(bac=0, pv=0, ev=0, ac=0)
    assert z["cpi"] == 1.0 and z["spi"] == 1.0 and z["eac"] == 0.0 and z["status"] == "green"


def test_evm_and_transition_ui_and_api():
    with TestClient(app, raise_server_exceptions=True) as client:
        import app.main as _M, app.p4 as _p4
        from app.p4 import kcontracts as K, apiread
        for _m in _p4.mods():
            _M.T.env.globals.update(getattr(_m, "JINJA", {}))
        K.migrate()

        pw = "Pw-12345678!evm"
        if not q("SELECT id FROM users WHERE username='evm_adm'", one=True):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
               ("evm_adm", hashpw(pw), "EVM Admin", "evm@x.invalid", "Admin,Contracts", 1))
        oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('EVM Org', NULL, '2026-01-01')")
        with conn() as c:
            c.execute("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES('evm_adm', ?, 'admin')", (oa,))

        kid = ex(
            "INSERT INTO fin_customer_contracts(org_id, opp_id, name, kind, start, end_date, value, status, notes, created) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (oa, None, "Enterprise Zero-Trust TO", "Services", "2026-01-01", "2027-12-31", 2000000, "Active", "", "2026-01-01"),
        )
        K.migrate()

        # Sign in as admin for UI routes
        import re
        _g = client.get("/login")
        _m = re.search(r'name="csrf_token" value="([^"]+)"', _g.text)
        csrf = _m.group(1) if _m else ""
        hdr = {"Origin": "http://testserver"}
        r_login = client.post("/login", data={"username": "evm_adm", "password": pw, "csrf_token": csrf}, headers=hdr, follow_redirects=False)
        assert r_login.status_code in (302, 303)

        # 1. UI EVM tab & POST
        r_evm_get = client.get(f"/contracts/{kid}?tab=evm")
        assert r_evm_get.status_code == 200
        assert "Earned Value Management" in r_evm_get.text
        _m2 = re.search(r'name="csrf_token" value="([^"]+)"', r_evm_get.text)
        if _m2: csrf = _m2.group(1)

        r_evm_post = client.post(
            f"/contracts/{kid}/evm",
            data={"period": "2026-11", "bac": "2000000", "pv": "600000", "ev": "620000", "ac": "610000", "note": "On track", "csrf_token": csrf},
            headers=hdr, follow_redirects=False,
        )
        assert r_evm_post.status_code in (302, 303)

        r_evm_get2 = client.get(f"/contracts/{kid}?tab=evm")
        assert r_evm_get2.status_code == 200
        assert "2026-11" in r_evm_get2.text and "1.02" in r_evm_get2.text

        # 2. UI Transition-In tab: seed 10-step template + toggle Complete
        r_seed = client.post(f"/contracts/{kid}/transition/seed", data={"csrf_token": csrf}, headers=hdr, follow_redirects=False)
        assert r_seed.status_code in (302, 303)
        # Idempotent second seed
        client.post(f"/contracts/{kid}/transition/seed", data={"csrf_token": csrf}, headers=hdr, follow_redirects=False)

        r_tr_get = client.get(f"/contracts/{kid}?tab=transition")
        assert r_tr_get.status_code == 200
        assert "Transition-In" in r_tr_get.text and "30/60/90" in r_tr_get.text
        assert "0/10" in r_tr_get.text

        tid = int(q("SELECT id FROM k_transition WHERE contract_id=? ORDER BY id LIMIT 1", (kid,), one=True)["id"])
        r_st = client.post(f"/contracts/{kid}/transition/{tid}/status", data={"status": "Complete", "csrf_token": csrf}, headers=hdr, follow_redirects=False)
        assert r_st.status_code in (302, 303)
        r_tr_get2 = client.get(f"/contracts/{kid}?tab=transition")
        assert "1/10" in r_tr_get2.text

        # 3. REST API v1 EVM & Transition-In
        import time, hashlib
        tok_rw = "mmit_evm_rw_" + os.urandom(8).hex()
        tok_ro = "mmit_evm_ro_" + os.urandom(8).hex()
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
           (hashlib.sha256(tok_rw.encode()).hexdigest(), "cli-evm-rw", oa, "compliance:read compliance:write", time.time() + 3600, "evm-rw", "evm_adm", "2026-12-23"))
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
           (hashlib.sha256(tok_ro.encode()).hexdigest(), "cli-evm-ro", oa, "compliance:read", time.time() + 3600, "evm-ro", "evm_adm", "2026-12-23"))
        h_rw = {"Authorization": f"Bearer {tok_rw}"}
        h_ro = {"Authorization": f"Bearer {tok_ro}"}
        client.cookies.clear()

        g_evm = client.get(f"/api/v1/contracts/{kid}/evm", headers=h_ro)
        assert g_evm.status_code == 200
        body = g_evm.json()
        assert body["count"] == 1 and body["items"][0]["period"] == "2026-11" and body["items"][0]["status"] == "green"

        # Read-only token rejected on POST
        assert client.post(f"/api/v1/contracts/{kid}/evm", headers=h_ro, json={"period": "2026-12", "pv": 800000, "ev": 700000, "ac": 820000}).status_code == 403

        # Write EVM succeeds
        p_evm = client.post(
            f"/api/v1/contracts/{kid}/evm",
            headers=h_rw,
            json={"period": "2026-12", "bac": 2000000, "pv": 800000, "ev": 700000, "ac": 820000, "note": "Vendor delay"},
        )
        assert p_evm.status_code == 201
        ev2 = p_evm.json()
        assert ev2["period"] == "2026-12" and ev2["status"] == "red" and ev2["cpi"] < 0.90

        # Read Transition-In
        g_tr = client.get(f"/api/v1/contracts/{kid}/transition", headers=h_ro)
        assert g_tr.status_code == 200
        assert g_tr.json()["count"] == 10

        # Add custom transition milestone via API
        p_tr = client.post(
            f"/api/v1/contracts/{kid}/transition",
            headers=h_rw,
            json={"phase": "Day 61-90", "milestone": "Customer ATO Sign-off", "owner": "ISSO", "due": "2026-03-31", "status": "Complete"},
        )
        assert p_tr.status_code == 201
        assert p_tr.json()["milestone"] == "Customer ATO Sign-off"

        g_tr2 = client.get(f"/api/v1/contracts/{kid}/transition", headers=h_ro).json()
        assert g_tr2["count"] == 11

        # 404 on unknown contract
        assert client.get("/api/v1/contracts/999999/evm", headers=h_ro).status_code == 404
        assert client.get("/api/v1/contracts/999999/transition", headers=h_ro).status_code == 404
