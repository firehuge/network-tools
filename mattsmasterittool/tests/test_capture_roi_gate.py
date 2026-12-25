"""Tests for v0.88 Enterprise Bid/No-Bid Gate Scorecard & B&P Capture ROI Analytics."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_roi88_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_capture_roi_and_bid_gate_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute(
                "INSERT INTO bd_win_loss(opp_number, title, customer_agency, outcome, primary_reason, our_price, winning_price, bp_cost) "
                "VALUES('OPP-1', 'Zero-Trust Cloud', 'DoD', 'Won', 'Technical fit', 10000000, 10000000, 200000)"
            )
            c.execute(
                "INSERT INTO bd_win_loss(opp_number, title, customer_agency, outcome, primary_reason, our_price, winning_price, bp_cost) "
                "VALUES('OPP-2', 'Legacy O&M', 'DoD', 'Lost', 'Price', 5500000, 5000000, 100000)"
            )
            c.execute(
                "INSERT INTO bd_opps(org_id, number, name, customer_name, stage, est_value, p_win) "
                "VALUES(1, 'OPP-99', 'Unscored Mega Bid', 'DoD', 'Capture', 8000000, 20)"
            )

        r1 = cl.get("/api/v1/proposals/capture-roi-audit?agency=DoD")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["won_count"] == 1
        assert d1["summary"]["lost_count"] == 1
        assert d1["summary"]["win_rate_count_pct"] == 50.0
        assert d1["summary"]["bp_roi_multiple"] > 30.0
        assert d1["summary"]["gate_review_gaps"] >= 1

        r2 = cl.get("/api/v1/proposals/capture-roi-audit?agency=DoD&format=markdown")
        assert r2.status_code == 200
        assert "Enterprise Capture ROI" in r2.text
        assert "Unscored Mega Bid" in r2.text
