"""Tests for v0.82 Contract-Cliff Renewal Radar & Unified CISO/CFO/Capture Executive Scorecard."""
import datetime as dt
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_exec82_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_renewal_cliff_and_govcon_exec_scorecard(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    today = dt.datetime.now(dt.timezone.utc).date()
    d20 = (today + dt.timedelta(days=20)).isoformat()
    d75 = (today + dt.timedelta(days=75)).isoformat()

    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute(
                "INSERT INTO fin_customer_contracts(org_id, name, kind, start, end_date, value, status) VALUES(1, 'Enterprise Cloud SOC Support', 'FFP', '2025-01-01', ?, 4500000.0, 'Active')",
                (d20,),
            )
            cid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            c.execute(
                "INSERT INTO k_options(contract_id, period, start, end, value, exercise_by, status) VALUES(?, 'Option Year 2', ?, '2027-12-31', 1500000.0, ?, 'Pending')",
                (cid, d20, d75),
            )

        r1 = cl.get("/api/v1/contracts/renewal-cliff?days=180")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["expiring_contracts_count"] >= 1
        assert d1["revenue_at_risk"] >= 4500000.0
        assert d1["pending_options_count"] >= 1
        assert d1["recompete_gaps_count"] >= 1

        r2 = cl.get("/api/v1/exec/govcon-scorecard?days=180")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["overall_grade"] in ("A", "B", "C", "D", "F")
        assert "cfo" in d2["pillars"] and "capture" in d2["pillars"] and "ciso" in d2["pillars"]

        r3 = cl.get("/api/v1/exec/govcon-scorecard?format=markdown")
        assert r3.status_code == 200
        assert "Enterprise GovCon Executive Scorecard" in r3.text
        assert "CFO Pillar" in r3.text
