"""Tests for v0.78 US Treasury Fiscal Data API — CAS 414 FCCM & Prompt Payment Act."""
import os
import re
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_tr_"))

from fastapi.testclient import TestClient
from app.main import app
from app.db import conn, ex, q, hashpw, now
from app.p4 import pricing


def _make_token(client, org_id, scopes):
    cid = f"tr_{org_id}_{abs(hash(scopes)) % 100000}"
    sec = "Tr-Api-Secret-781!"
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, cid, cid, hashpw(sec), scopes, "tr_adm", now()),
    )
    r = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _login(cl, username, password):
    r = cl.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    cl.post("/login", data={"username": username, "password": password, **({"csrf_token": m.group(1)} if m else {})})


def test_treasury_cas414_and_prompt_pay():
    with TestClient(app) as cl:
        pw = "Tr-Test-Pass-2026!"
        if not q("SELECT 1 FROM users WHERE username='tr_adm'", one=True):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)",
               ("tr_adm", hashpw(pw), "Tr Admin", "ta@x.invalid", "Admin"))
        _login(cl, "tr_adm", pw)

        # 1. Idempotent demo seed
        from scripts.seed_full_demo import seed_078_treasury_rates
        with conn() as c:
            seed_078_treasury_rates(c, 1, {})
            seed_078_treasury_rates(c, 1, {})
        assert q("SELECT COUNT(*) n FROM price_treasury_rates_cache WHERE record_date='2026-11-30'", one=True)["n"] == 5

        # 2. Offline-first calculation math
        tr = pricing.fetch_treasury_rates(live=False)
        assert tr["cached"] is True and tr["record_date"] == "2026-11-30"
        calc = pricing.compute_cas414_and_prompt_pay(
            tr,
            security="Treasury Notes",
            facilities_nbv=2500000.0,
            allocation_base=10000000.0,
            contract_base=1500000.0,
            invoice_amount=250000.0,
            days_late=15,
        )
        assert calc["benchmark_rate_pct"] == 3.451
        assert calc["pool_fccm_dollars"] == 86275.0
        assert calc["fccm_factor_pct"] == 0.8628
        assert calc["contract_fccm_dollars"] == 12942.0
        assert calc["prompt_pay_penalty_dollars"] == 354.56

        # 3. Web page renders cleanly
        rw = cl.get("/pricing/treasury")
        assert rw.status_code == 200, rw.status_code
        assert "CAS 414 FCCM" in rw.text
        assert "3.451%" in rw.text

        # 4. REST API v1 with pricing:read scope
        tok = _make_token(cl, 1, "pricing:read")
        ra = cl.get("/api/v1/pricing/treasury?security=Treasury+Notes", headers={"Authorization": f"Bearer {tok}"})
        assert ra.status_code == 200, ra.text
        j = ra.json()
        assert j["record_date"] == "2026-11-30"
        assert j["calculation"]["contract_fccm_dollars"] == 12942.0
