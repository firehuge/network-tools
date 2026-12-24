"""Tests for v0.85 FAR 15.305 Past Performance / CPARS Narratives & Vendor Ticket Diagnostics."""
import datetime as dt
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v085_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_cpars_narratives_and_vendor_diagnostics(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    old_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=36)).strftime("%Y-%m-%d %H:%M:%S")
    due_soon = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=10)).isoformat()

    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute(
                "INSERT INTO k_past_perf(org_id, contract_number, title, customer_agency, role, naics, contract_type, total_value, pop_start, pop_end, cpars_quality, cpars_schedule, cpars_cost, cpars_management, summary) "
                "VALUES(1, 'W912HQ-25-C-0011', 'Zero-Trust SOC Modernization', 'DoD', 'Prime', '541512', 'FFP', 12000000, '2025-01-01', '2027-12-31', 'Exceptional', 'Very Good', 'Very Good', 'Exceptional', '99.99% uptime.')"
            )
            c.execute(
                "INSERT INTO k_cpars(contract_id, period, due, interim_or_final, rebuttal_deadline, status) VALUES(1, '2026-Annual', ?, 'Interim', ?, 'Open')",
                (due_soon, due_soon),
            )
            c.execute("INSERT INTO vendors(name, org_id) VALUES('Acme Hardware TAC', 1)")
            vid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            c.execute(
                "INSERT INTO vendor_cases(vendor_id, asset_id, case_no, rma_no, severity, status, summary, created, updated) VALUES(?, 999, 'CASE-9001', 'RMA-442', 'High', 'Open', 'Chassis PSU failure', ?, ?)",
                (vid, old_ts, old_ts),
            )

        r1 = cl.get("/api/v1/contracts/cpars-narratives?naics=541512")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["count"] >= 1
        assert d1["narratives"][0]["far_15_305_relevance"] == "Very Relevant"
        assert len(d1["open_cpars_rebuttal_alerts"]) >= 1

        r2 = cl.get("/api/v1/contracts/cpars-narratives?format=markdown")
        assert r2.status_code == 200
        assert "W912HQ-25-C-0011" in r2.text

        r3 = cl.get("/api/v1/ops/vendor-ticket-diagnostics?vendor=Acme")
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["summary"]["open_cases"] == 1
        assert d3["summary"]["sla_breaches"] == 1
        assert d3["summary"]["active_rmas"] == 1
        assert d3["summary"]["entitlement_gaps"] == 1

        r4 = cl.get("/api/v1/ops/vendor-ticket-diagnostics?vendor=Acme&format=markdown")
        assert r4.status_code == 200
        assert "CASE-9001" in r4.text
