"""Tests for v0.84 DCAA Indirect Rate, EIA-748 EVM & FAR 52.232-22 CLIN Funding Auditor."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_dcaa84_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts as KC


def test_evm_dcaa_and_clin_funding_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute(
                "INSERT INTO price_rates(org_id, name, pool, fringe_pct, overhead_pct, ga_pct) VALUES(1, 'FY26 Onsite Provisional', 'onsite', '32.0', '45.0', '12.0')"
            )
            c.execute(
                "INSERT INTO k_evm(contract_id, period, bac, pv, ev, ac, note, who, ts) VALUES(9, '2026-Q4', 5000000, 2000000, 1600000, 2000000, 'Cost overrun', 'test', '2026-12-24')"
            )
            c.execute(
                "INSERT INTO k_clins(contract_id, clin, description, type, period, ceiling, funded) VALUES(9, '0001', 'SOC Operations', 'T&M', 'Base', 1000000, 0)"
            )
        KC.add_mod({"username": "test"}, 9, "P00001", "Funding", "2026-01-15", "Base funding", {"0001": 820000.0})

        r1 = cl.get("/api/v1/contracts/evm-dcaa-audit?contract_id=9")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["rate_pools_audited"] >= 1
        assert d1["summary"]["evm_snapshots_audited"] == 1
        assert d1["evm_snapshots"][0]["status"] == "red"
        assert d1["summary"]["far_52_232_22_alerts"] == 1
        assert len(d1["findings"]) >= 2

        r2 = cl.get("/api/v1/contracts/evm-dcaa-audit?contract_id=9&format=markdown")
        assert r2.status_code == 200
        assert "DCAA Indirect Rate, EIA-748 EVM" in r2.text
        assert "FAR 52.232-22" in r2.text
