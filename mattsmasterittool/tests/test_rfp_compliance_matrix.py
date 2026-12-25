"""Tests for v0.92 RFP Section L/M Compliance Matrix & GAO Bid-Protest Risk Auditor."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v92_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_rfp_compliance_matrix_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            oid = c.execute(
                "INSERT INTO bd_opps(org_id, number, name, customer_name, stage, est_value, due_ts) "
                "VALUES(1, 'RFP-2026-92', 'Enterprise SOC Modernization', 'DoD', 'Proposal', 18000000, '2026-12-28')"
            ).lastrowid
            c.execute(
                "INSERT INTO bd_requirements(opp_id, ref, text, req_type, response_status, owner, response, sort) "
                "VALUES(?, 'L.1', 'SPRS score proof', 'Must', 'Complete', 'ISSM', 'Attached', 1)", (oid,)
            )
            c.execute(
                "INSERT INTO bd_requirements(opp_id, ref, text, req_type, response_status, owner, response, sort) "
                "VALUES(?, 'L.2', 'Key personnel LOCs', 'Must', 'Not started', '', '', 2)", (oid,)
            )
            c.execute(
                "INSERT INTO bd_pricing(opp_id, category, description, qty, unit_cost) VALUES(?, 'Labor', 'ISSM', 1920, 0)", (oid,)
            )

        r1 = cl.get(f"/api/v1/proposals/compliance-matrix-audit?opp_id={oid}")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["active_proposals_audited"] == 1
        assert d1["summary"]["critical_disqualification_risks"] == 1
        assert d1["summary"]["overall_mandatory_coverage_pct"] == 50.0

        r2 = cl.get(f"/api/v1/proposals/compliance-matrix-audit?opp_id={oid}&format=markdown")
        assert r2.status_code == 200
        assert "Enterprise SOC Modernization" in r2.text
        assert "missing an owner" in r2.text
