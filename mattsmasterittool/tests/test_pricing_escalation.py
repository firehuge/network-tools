"""Tests for v0.77 BLS CPI-U multi-year labor escalation & US Federal Holidays billable-hours calendar."""
import os
import re
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_esc_"))

from fastapi.testclient import TestClient
from app.main import app
from app.db import conn, ex, q, hashpw, now
from app.p4 import pricing, tenancy


def _make_token(client, org_id, scopes):
    cid = f"pd_{org_id}_{abs(hash(scopes)) % 100000}"
    sec = "Pd-Api-Secret-771!"
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, cid, cid, hashpw(sec), scopes, "pd_adm", now()),
    )
    r = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _login(cl, username, password):
    r = cl.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    cl.post("/login", data={"username": username, "password": password, **({"csrf_token": m.group(1)} if m else {})})


def test_escalation_math_and_api():
    with TestClient(app) as cl:
        pw = "Esc-Test-Pass-2026!"
        if not q("SELECT 1 FROM users WHERE username='esc_admin'", one=True):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)",
               ("esc_admin", hashpw(pw), "Esc Admin", "ea@x.invalid", "Admin"))
        _login(cl, "esc_admin", pw)

        # 1. Seed idempotency
        from scripts.seed_full_demo import seed_077_bls_holidays
        with conn() as c:
            seed_077_bls_holidays(c, 1, {})
            seed_077_bls_holidays(c, 1, {})
        assert q("SELECT COUNT(*) n FROM price_bls_cpi_cache WHERE series_id='CUUR0000SA0'", one=True)["n"] == 1
        assert q("SELECT COUNT(*) n FROM price_fed_holidays_cache WHERE year=2026", one=True)["n"] == 1

        # 2. Offline-first calculation math
        cpi = pricing.fetch_bls_cpi("CUUR0000SA0", live=False)
        hol = pricing.fetch_fed_holidays(2026, live=False)
        assert cpi["cached"] is True and cpi["latest_value"] == 336.040
        assert hol["cached"] is True and hol["weekday_holidays"] == 11
        calc = pricing.compute_escalation_and_calendar(cpi, hol, base_rate=150.0, years=5, pto_days=15, sick_days=5)
        # 2026 has 261 weekdays = 2088 gross hrs; minus 88 hol - 120 PTO - 40 sick = 1840 net billable hrs
        assert calc["weekdays"] == 261
        assert calc["gross_hours"] == 2088
        assert calc["net_billable_hours"] == 1840
        assert len(calc["schedule"]) == 5
        assert calc["schedule"][0]["hourly_rate"] == 150.0
        assert calc["schedule"][1]["hourly_rate"] == 154.5

        # 3. Web page renders cleanly
        rw = cl.get("/pricing/escalation?year=2026&base_rate=150&years=5")
        assert rw.status_code == 200, rw.status_code
        assert "Labor Escalation &amp; Federal Billable Calendar" in rw.text
        assert "1840 hrs" in rw.text
        assert "New Year" in rw.text

        # 4. REST API v1 with pricing:read scope + validation
        raw_tok = _make_token(cl, 1, "pricing:read")
        ra = cl.get("/api/v1/pricing/escalation?year=2026&base_rate=150&years=5", headers={"Authorization": f"Bearer {raw_tok}"})
        assert ra.status_code == 200, ra.text
        j = ra.json()
        assert j["bls_cpi"]["series_id"] == "CUUR0000SA0"
        assert j["federal_holidays"]["weekday_holidays"] == 11
        assert j["calculation"]["net_billable_hours"] == 1840

        # Invalid series ID rejected with 400
        rb = cl.get("/api/v1/pricing/escalation?series=bad-id!!", headers={"Authorization": f"Bearer {raw_tok}"})
        assert rb.status_code == 400
