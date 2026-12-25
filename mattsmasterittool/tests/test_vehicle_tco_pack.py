"""Tests for v0.89 GWAC/IDIQ Vehicle Ceiling Auditor & Enterprise TCO/ROI Proof-Pack."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v89_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_vehicle_ceiling_and_enterprise_tco(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            cur = c.execute(
                "INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(1, 'GSA Alliant 3 Task Order', 'GWAC', 10000000, 'Active')"
            )
            cid = cur.lastrowid
            c.execute("INSERT INTO k_clins(contract_id, clin, description, ceiling, funded) VALUES(?, '0001', 'Cyber Ops', 10000000, 0)", (cid,))
            c.execute("INSERT INTO k_mods(contract_id, mod_no, kind, funding_delta) VALUES(?, 'P00001', 'Funding', '{\"0001\": 9000000}')", (cid,))
            c.execute("UPDATE k_clins SET funded=9000000 WHERE contract_id=? AND clin='0001'", (cid,))

        r1 = cl.get("/api/v1/contracts/vehicle-ceiling-audit?threshold_pct=85")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["active_vehicles"] >= 1
        assert d1["summary"]["at_risk_vehicles"] >= 1
        assert d1["summary"]["overall_utilization_pct"] >= 85.0

        r2 = cl.get("/api/v1/contracts/vehicle-ceiling-audit?format=markdown")
        assert r2.status_code == 200
        assert "GSA Alliant 3 Task Order" in r2.text

        r3 = cl.get("/api/v1/exec/enterprise-tco-pack?seats=40&firewalls=12&servers=100")
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["summary"]["estimated_annual_savings_usd"] > 0
        assert d3["summary"]["tools_consolidated"] == 6

        r4 = cl.get("/api/v1/exec/enterprise-tco-pack?format=markdown")
        assert r4.status_code == 200
        assert "Tool-Consolidation TCO & ROI Proof Pack" in r4.text
