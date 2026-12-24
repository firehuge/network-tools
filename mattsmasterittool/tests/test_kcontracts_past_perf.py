"""Tests for Past Performance & CPARS Reference Library + FAR 15.305 Matcher (v0.72)."""
import datetime as dt
import os, pathlib, re, sys, tempfile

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
from app.p4 import kcontracts as KC

PW = "Pw-12345678!x"


def _csrf(client, path):
    txt = client.get(path).text
    m = re.search(r'name="csrf_token" value="([^"]+)"', txt) or re.search(r'meta name="csrf-token" content="([^"]+)"', txt)
    assert m, f"no csrf token on {path}"
    return m.group(1)


def _make_token(client, org_id, scopes):
    cid = f"pp_{org_id}_{abs(hash(scopes)) % 100000}"
    sec = "Pp-Api-Secret-991!"
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, cid, cid, hashpw(sec), scopes, "pp_adm", now()),
    )
    r = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_score_past_perf_far15305():
    rec = {
        "role": "Prime",
        "naics": "541512",
        "total_value": 15_000_000.0,
        "pop_end": "2026-12-31",
        "cpars_quality": "Exceptional",
        "cpars_schedule": "Exceptional",
        "cpars_cost": "Very Good",
        "cpars_management": "Exceptional",
        "capabilities": "Zero Trust, Firewall, PKI, CMMC",
        "title": "Zero-Trust Modernization",
        "summary": "Delivered automated PKI and firewall hardening.",
    }
    res = KC.score_past_perf(rec, target_naics="541512", target_value=20_000_000, target_tags="Zero Trust, Firewall, PKI", today=dt.date(2026, 12, 24))
    assert res["score"] == 100
    assert res["relevance"] == "Very Relevant"
    assert res["cpars_confidence"] == "Substantial Confidence"
    assert res["cpars_avg"] == 4.75


def test_past_perf_ui_csv_and_api_v1():
    with TestClient(app, raise_server_exceptions=True) as client:
        ex(
            "INSERT OR IGNORE INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
            ("pp_adm", hashpw(PW), "PP Admin", "pp@x.invalid", "Admin,Contracts", 1),
        )
        oid = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PP Demo Org', NULL, '2026-01-01')")
        with conn() as c:
            c.execute("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES('pp_adm', ?, 'admin')", (oid,))

        assert client.post(
            "/login",
            data={"csrf_token": _csrf(client, "/login"), "username": "pp_adm", "password": PW},
            follow_redirects=False,
        ).status_code in (302, 303)

        r = client.get("/contracts/past-performance")
        assert r.status_code == 200
        assert "Past Performance &amp; CPARS Reference Library" in r.text

        r_add = client.post(
            "/contracts/past-performance",
            data={
                "csrf_token": _csrf(client, "/contracts/past-performance"),
                "contract_number": "GS-35F-TEST-01",
                "title": "Zero Trust Network Ops",
                "customer_agency": "Civilian Cyber Office",
                "role": "Prime",
                "naics": "541512",
                "contract_type": "FFP",
                "total_value": "12000000",
                "pop_start": "2024-01-01",
                "pop_end": "2026-12-31",
                "cpars_quality": "Exceptional",
                "cpars_schedule": "Very Good",
                "cpars_cost": "Very Good",
                "cpars_management": "Exceptional",
                "capabilities": "Zero Trust, Firewall, PKI",
                "cor_name": "J. Smith, COR",
            },
            follow_redirects=False,
        )
        assert r_add.status_code in (302, 303)

        rcsv = client.get("/contracts/past-performance/export.csv?naics=541512&value=10000000&tags=Zero+Trust")
        assert rcsv.status_code == 200
        assert "GS-35F-TEST-01" in rcsv.text
        assert "Very Relevant" in rcsv.text

        tok_ro = _make_token(client, oid, "compliance:read")
        tok_rw = _make_token(client, oid, "compliance:read compliance:write")
        h_ro = {"Authorization": f"Bearer {tok_ro}"}
        h_rw = {"Authorization": f"Bearer {tok_rw}"}

        rl = client.get("/api/v1/contracts/past-performance", headers=h_ro)
        assert rl.status_code == 200
        assert any(i["contract_number"] == "GS-35F-TEST-01" for i in rl.json()["items"])

        assert client.post("/api/v1/contracts/past-performance", json={"contract_number": "X", "title": "Y"}, headers=h_ro).status_code == 403

        rc = client.post(
            "/api/v1/contracts/past-performance",
            json={
                "contract_number": "API-PP-02",
                "title": "Cloud SecOps & SBOM",
                "customer_agency": "Defense Agency",
                "role": "Prime",
                "naics": "541512",
                "total_value": 20000000,
                "pop_end": "2027-06-30",
                "capabilities": "Cloud, SBOM, OSV",
            },
            headers=h_rw,
        )
        assert rc.status_code == 201

        rm = client.get("/api/v1/contracts/past-performance/match?naics=541512&value=15000000&tags=Cloud,SBOM", headers=h_ro)
        assert rm.status_code == 200
        mdata = rm.json()
        assert mdata["total"] >= 2
        assert mdata["matches"][0]["contract_number"] == "API-PP-02"
