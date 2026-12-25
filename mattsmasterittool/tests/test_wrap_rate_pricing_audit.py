"""Tests for v0.94 DCAA Indirect Wrap-Rate, Labor Margin & TINA Pricing Sanity Auditor."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v94_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_wrap_rate_pricing_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            oid = c.execute(
                "INSERT INTO bd_opps(org_id, number, name, customer_name, stage, est_value) "
                "VALUES(1, 'RFP-94', 'Federal Cyber Modernization', 'GSA', 'Proposal', 500000)"
            ).lastrowid
            c.execute("INSERT INTO bd_pricing(opp_id, category, description, qty, unit_cost, markup_pct) VALUES(?, 'Labor', 'Architect', 1000, 100, 3)", (oid,))
            c.execute("INSERT INTO bd_pricing(opp_id, category, description, qty, unit_cost, markup_pct) VALUES(?, 'ODC', 'HSM Gear', 1, 100000, 60)", (oid,))

        r1 = cl.get(f"/api/v1/contracts/wrap-rate-pricing-audit?opp_id={oid}")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["priced_proposals"] == 1
        assert d1["summary"]["flagged_proposals"] == 1
        assert d1["flagged"][0]["severity"] == "critical"

        r2 = cl.get(f"/api/v1/contracts/wrap-rate-pricing-audit?opp_id={oid}&format=markdown")
        assert r2.status_code == 200
        assert "FAR 15.403-4 TINA" in r2.text
        assert "Federal Cyber Modernization" in r2.text
