"""Tests for Enterprise Tool-Consolidation & ROI/TCO Calculator (v0.71)."""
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
from app.p4 import execdash as EXD
from app.p4 import tenancy as ten

PW = "Pw-12345678!x"


def _csrf(client, path):
    txt = client.get(path).text
    m = re.search(r'name="csrf_token" value="([^"]+)"', txt) or re.search(r'meta name="csrf-token" content="([^"]+)"', txt)
    assert m, f"no csrf token on {path}"
    return m.group(1)



def _make_token(client, org_id, scopes):
    cid = f"roi_{org_id}_{abs(hash(scopes)) % 100000}"
    sec = "Roi-Api-Secret-991!"
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, cid, cid, hashpw(sec), scopes, "roi_adm", now()),
    )
    r = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_compute_roi_tco_math():
    p = EXD.ROI_PRESETS["govcon_prime"]
    res = EXD.compute_roi_tco(
        p["assets_count"], p["it_headcount"], p["hourly_rate"], p["mmit_annual_cost"], p["enabled_keys"]
    )
    assert res["tools_consolidated"] == 14
    assert res["incumbent_annual_spend"] > 500_000
    assert res["annual_license_savings"] == round(res["incumbent_annual_spend"] - p["mmit_annual_cost"], 2)
    assert res["year1_net_savings"] > res["annual_license_savings"]
    assert res["three_year_savings"] == round(res["year1_net_savings"] * 3.0, 2)
    assert res["payback_months"] > 0
    assert len(res["breakdown"]) == 14


def test_exec_roi_ui_csv_and_api_v1():
    with TestClient(app, raise_server_exceptions=True) as client:
        ex(
            "INSERT OR IGNORE INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
            ("roi_adm", hashpw(PW), "ROI Admin", "roi@x.invalid", "Admin,Executive", 1),
        )
        oid = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('ROI Demo Org', NULL, '2026-01-01')")
        with conn() as c:
            c.execute("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES('roi_adm', ?, 'admin')", (oid,))

        rlg = client.post(
            "/login",
            data={"csrf_token": _csrf(client, "/login"), "username": "roi_adm", "password": PW},
            follow_redirects=False,
        )
        assert rlg.status_code in (302, 303)

        r = client.get("/exec/roi?preset=high_velocity_ops")
        assert r.status_code == 200
        assert "Enterprise Tool-Consolidation" in r.text
        assert "High-Velocity Aerospace" in r.text

        tok = _csrf(client, "/exec/roi")
        r_save = client.post(
            "/exec/roi/save",
            data={
                "csrf_token": tok,
                "name": "Q1 Consolidation Model",
                "archetype": "midmarket_msp",
                "assets_count": "400",
                "it_headcount": "12",
                "hourly_rate": "120",
                "mmit_annual_cost": "20000",
                "cat_enabled": ["itsm", "fw_config", "pki_certs"],
                "notes": "Board review baseline",
            },
            follow_redirects=False,
        )
        assert r_save.status_code in (302, 303)

        tok_ro = _make_token(client, oid, "exec:read")
        tok_rw = _make_token(client, oid, "exec:read exec:write")
        h_ro = {"Authorization": f"Bearer {tok_ro}"}
        h_rw = {"Authorization": f"Bearer {tok_rw}"}

        rp = client.get("/api/v1/exec/roi/presets", headers=h_ro)
        assert rp.status_code == 200
        pdata = rp.json()
        assert len(pdata["presets"]) == 3
        assert len(pdata["categories"]) == 14

        rl = client.get("/api/v1/exec/roi/scenarios", headers=h_ro)
        assert rl.status_code == 200
        items = rl.json()["items"]
        assert any(i["name"] == "Q1 Consolidation Model" for i in items)
        sid = next(i["id"] for i in items if i["name"] == "Q1 Consolidation Model")

        rcsv = client.get(f"/exec/roi/{sid}.csv")
        assert rcsv.status_code == 200
        assert "text/csv" in rcsv.headers["content-type"]
        assert "Q1 Consolidation Model" in rcsv.text

        assert client.post("/api/v1/exec/roi/scenarios", json={"name": "Nope"}, headers=h_ro).status_code == 403

        rc = client.post(
            "/api/v1/exec/roi/scenarios",
            json={
                "name": "API Prime Model",
                "archetype": "govcon_prime",
                "assets_count": 1000,
                "it_headcount": 25,
                "hourly_rate": 130.0,
                "mmit_annual_cost": 36000.0,
                "enabled_keys": ["itsm", "grc_cmmc", "contracts_evm"],
            },
            headers={**h_rw, "Idempotency-Key": "roi-test-1"},
        )
        assert rc.status_code == 201
        cdata = rc.json()
        assert cdata["tools_consolidated"] == 3
        assert len(cdata["breakdown"]) == 14
