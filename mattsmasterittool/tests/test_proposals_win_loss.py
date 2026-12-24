"""Tests for Win/Loss & FAR 15.505/15.506 Debriefing Analytics (v0.76)."""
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
from app.p4 import proposals as PR

PW = "Pw-12345678!x"


def _csrf(client, path):
    txt = client.get(path).text
    m = re.search(r'name="csrf_token" value="([^"]+)"', txt) or re.search(r'meta name="csrf-token" content="([^"]+)"', txt)
    assert m
    return m.group(1)


def _make_token(client, org_id, scopes):
    cid = f"wl_{org_id}_{abs(hash(scopes)) % 100000}"
    sec = "Wl-Api-Secret-661!"
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, cid, cid, hashpw(sec), scopes, "wl_adm", now()),
    )
    r = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_compute_win_loss_summary_math():
    rows = [
        {"outcome": "Won", "primary_reason": "Technical fit", "our_price": 10_000_000, "winning_price": 10_000_000, "bp_cost": 100_000},
        {"outcome": "Lost", "primary_reason": "Price", "our_price": 11_000_000, "winning_price": 10_000_000, "bp_cost": 100_000},
    ]
    s = PR.compute_win_loss_summary(rows)
    assert s["win_rate_count_pct"] == 50.0
    assert s["won_value"] == 10_000_000.0
    assert s["bp_roi"] == 50.0
    assert s["avg_price_delta_pct"] == 5.0


def test_win_loss_ui_csv_and_api_v1():
    with TestClient(app, raise_server_exceptions=True) as client:
        ex(
            "INSERT OR IGNORE INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
            ("wl_adm", hashpw(PW), "WL Admin", "wl@x.invalid", "Admin,Proposal", 1),
        )
        oid = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('WL Demo Org', NULL, '2026-01-01')")
        with conn() as c:
            c.execute("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES('wl_adm', ?, 'admin')", (oid,))

        assert client.post(
            "/login",
            data={"csrf_token": _csrf(client, "/login"), "username": "wl_adm", "password": PW},
            follow_redirects=False,
        ).status_code in (302, 303)

        r = client.get("/proposals/win-loss")
        assert r.status_code == 200
        assert "Win/Loss &amp; FAR 15.506 Debriefing Analytics" in r.text

        r_add = client.post(
            "/proposals/win-loss",
            data={
                "csrf_token": _csrf(client, "/proposals/win-loss"),
                "opp_number": "OPP-TEST-01",
                "title": "Zero Trust Network Award",
                "customer_agency": "Civilian Agency",
                "outcome": "Won",
                "primary_reason": "Technical fit",
                "our_price": "15000000",
                "winning_price": "15000000",
                "bp_cost": "150000",
                "debrief_type": "FAR 15.506 Post-Award",
                "debrief_date": "2026-12-20",
                "lessons_learned": "Live demo sealed technical win.",
            },
            follow_redirects=False,
        )
        assert r_add.status_code in (302, 303)

        rcsv = client.get("/proposals/win-loss/export.csv")
        assert rcsv.status_code == 200
        assert "OPP-TEST-01" in rcsv.text

        tok_ro = _make_token(client, oid, "proposals:read")
        tok_rw = _make_token(client, oid, "proposals:read proposals:write")
        h_ro = {"Authorization": f"Bearer {tok_ro}"}
        h_rw = {"Authorization": f"Bearer {tok_rw}"}

        assert client.get("/api/v1/proposals/win-loss", headers=h_ro).status_code == 200
        assert client.post("/api/v1/proposals/win-loss", json={"title": "Blocked"}, headers=h_ro).status_code == 403
        rc = client.post(
            "/api/v1/proposals/win-loss",
            json={"opp_number": "OPP-TEST-02", "title": "Lost Bid", "outcome": "Lost", "primary_reason": "Price", "our_price": 12000000, "winning_price": 10000000, "bp_cost": 100000},
            headers=h_rw,
        )
        assert rc.status_code == 201

        rs = client.get("/api/v1/proposals/win-loss/summary", headers=h_ro)
        assert rs.status_code == 200
        assert rs.json()["won"] >= 1 and rs.json()["lost"] >= 1
