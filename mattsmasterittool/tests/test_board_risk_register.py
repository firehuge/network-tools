"""Tests for v0.95 Unified Enterprise & GovCon Board Risk Register."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v95_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_board_risk_register(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            kid = c.execute("INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(1, 'Enterprise SOC Contract', 'CPFF', 4000000, 'Active')").lastrowid
            clid = c.execute("INSERT INTO k_clins(contract_id, clin, description, ceiling, funded) VALUES(?, '0001', 'Ops', 4000000, 0)", (kid,)).lastrowid
            c.execute("INSERT INTO k_mods(contract_id, mod_no, kind, funding_delta) VALUES(?, 'P00001', 'Funding', '{\"0001\": 1000000}')", (kid,))
            c.execute("UPDATE k_clins SET funded=1000000 WHERE id=?", (clid,))
            c.execute("INSERT INTO k_burn(contract_id, clin_id, month, source, amount) VALUES(?, ?, '2026-11', 'Labor', 850000)", (kid, clid))

        r1 = cl.get("/api/v1/exec/board-risk-register?limit=20")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["critical_count"] >= 1
        assert d1["summary"]["domains_monitored"] == 6
        assert d1["risks"][0]["severity"] == "CRITICAL"

        r2 = cl.get("/api/v1/exec/board-risk-register?format=markdown")
        assert r2.status_code == 200
        assert "Enterprise & GovCon Board Risk Register" in r2.text
        assert "Enterprise SOC Contract" in r2.text
