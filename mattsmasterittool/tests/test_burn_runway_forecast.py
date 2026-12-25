"""Tests for v0.93 DCAA Monthly CLIN Burn-Rate & FAR 52.232-22 Runway Forecaster."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v93_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_burn_runway_forecast(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            kid = c.execute("INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(1, 'DoD Cloud Sustainment', 'CPFF', 5000000, 'Active')").lastrowid
            clid = c.execute("INSERT INTO k_clins(contract_id, clin, description, ceiling, funded) VALUES(?, '0001', 'Engineering', 5000000, 0)", (kid,)).lastrowid
            c.execute("INSERT INTO k_mods(contract_id, mod_no, kind, funding_delta) VALUES(?, 'P00001', 'Funding', '{\"0001\": 1000000}')", (kid,))
            c.execute("UPDATE k_clins SET funded=1000000 WHERE id=?", (clid,))
            c.execute("INSERT INTO k_burn(contract_id, clin_id, month, source, amount) VALUES(?, ?, '2026-10', 'Labor', 400000)", (kid, clid))
            c.execute("INSERT INTO k_burn(contract_id, clin_id, month, source, amount) VALUES(?, ?, '2026-11', 'Labor', 400000)", (kid, clid))

        r1 = cl.get(f"/api/v1/contracts/burn-runway-forecast?contract_id={kid}")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["critical_lof_notices"] == 1
        assert d1["clins"][0]["funded_burn_pct"] == 80.0
        assert d1["clins"][0]["runway_months"] == 0.5

        r2 = cl.get(f"/api/v1/contracts/burn-runway-forecast?contract_id={kid}&format=markdown")
        assert r2.status_code == 200
        assert "FAR 52.232-22" in r2.text
        assert "DoD Cloud Sustainment" in r2.text
