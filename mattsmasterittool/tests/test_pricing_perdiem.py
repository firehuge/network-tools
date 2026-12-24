"""Tests for GSA Per Diem v2 Travel ODC Estimator (FAR 31.205-46, v0.74)."""
import json, os, pathlib, re, sys, tempfile

D = tempfile.mkdtemp()
os.environ["ITOPS_DB"] = D + "/t.db"
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from app.db import conn, ex, hashpw, now
from app.main import app
from app.p4 import pricing as PR

PW = "Pw-12345678!x"


def _csrf(client, path):
    txt = client.get(path).text
    m = re.search(r'name="csrf_token" value="([^"]+)"', txt) or re.search(r'meta name="csrf-token" content="([^"]+)"', txt)
    assert m
    return m.group(1)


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


def test_far31_205_46_travel_odc_math():
    rate = {"meals": 92.0, "lodging_by_month": {"3": 276.0}}
    # 3 nights -> 4 trip days -> M&IE = 0.75 + 1 + 1 + 0.75 = 3.5 days
    est = PR.compute_travel_odc(rate, month=3, nights=3, travelers=2, airfare_each=450.0, rental_per_day=75.0)
    assert est["mie_effective_days"] == 3.5
    assert est["lodging_total"] == round(276.0 * 3 * 2, 2)
    assert est["mie_total"] == round(92.0 * 3.5 * 2, 2)
    assert est["airfare_total"] == 900.0
    assert est["ground_total"] == 300.0
    assert est["total_odc"] == round(1656.0 + 644.0 + 900.0 + 300.0, 2)


def test_perdiem_ui_and_api_v1_cache_first():
    with TestClient(app, raise_server_exceptions=True) as client:
        ex(
            "INSERT OR IGNORE INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
            ("pd_adm", hashpw(PW), "PD Admin", "pd@x.invalid", "Admin,Pricing", 1),
        )
        oid = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PD Demo Org', NULL, '2026-01-01')")
        with conn() as c:
            c.execute("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES('pd_adm', ?, 'admin')", (oid,))
            c.execute(
                "INSERT OR REPLACE INTO price_perdiem_cache(zip_code, fiscal_year, city, state, county, meals, lodging_json, fetched_ts, source) VALUES(?,?,?,?,?,?,?,?,?)",
                ("20001", 2026, "District of Columbia", "DC", "Washington DC", 92.0, json.dumps({"3": 276.0}), now(), "test-cache"),
            )

        assert client.post(
            "/login",
            data={"csrf_token": _csrf(client, "/login"), "username": "pd_adm", "password": PW},
            follow_redirects=False,
        ).status_code in (302, 303)

        r = client.get("/pricing/per-diem?zip=20001&year=2026&month=3&nights=3&travelers=2")
        assert r.status_code == 200
        assert "District of Columbia" in r.text
        assert "3,500.00" in r.text

        tok = _make_token(client, oid, "pricing:read")
        ra = client.get("/api/v1/pricing/per-diem?zip=20001&year=2026&month=3&nights=3&travelers=2", headers={"Authorization": f"Bearer {tok}"})
        assert ra.status_code == 200
        data = ra.json()
        assert data["cached"] is True
        assert data["estimate"]["total_odc"] == 3500.0

        # Invalid ZIP returns 400
        assert client.get("/api/v1/pricing/per-diem?zip=bad", headers={"Authorization": f"Bearer {tok}"}).status_code == 400
