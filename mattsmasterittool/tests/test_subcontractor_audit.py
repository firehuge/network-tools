"""Tests for v0.83 Subcontractor Flowdown & FAR 52.219-9 Small-Business Audit."""
import json
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_sub83_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_subcontractor_flowdown_and_sb_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute(
                "INSERT INTO k_subs(contract_id, sub_uei, sub_name, value, sb_type, flowdowns, status) VALUES(1, 'K9M4X7N2P8Q1', 'Apex Cyber Solutions LLC', 1000000.0, 'SDVOSB / WOSB / SDB / HUBZone', ?, 'Active')",
                (json.dumps(["FAR 52.204-21", "FAR 52.204-25", "DFARS 252.204-7012", "DFARS 252.204-7021"]),),
            )
            c.execute(
                "INSERT INTO k_subs(contract_id, sub_uei, sub_name, value, sb_type, flowdowns, status) VALUES(1, 'BADUEI', 'Gap Subcontractor LLC', 500000.0, 'Large', ?, 'Active')",
                (json.dumps(["FAR 52.204-21"]),),
            )

        r1 = cl.get("/api/v1/contracts/subcontractor-audit?contract_id=1")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["active_subcontractors"] == 2
        assert d1["compliant_subcontractors"] == 1
        assert d1["sb_goals_met"] == 5
        assert len(d1["findings"]) >= 2

        r2 = cl.get("/api/v1/contracts/subcontractor-audit?contract_id=1&format=markdown")
        assert r2.status_code == 200
        assert "FAR 52.219-9 Small-Business Subcontracting Goals" in r2.text
        assert "Gap Subcontractor LLC" in r2.text
