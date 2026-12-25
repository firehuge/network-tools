"""Tests for v0.91 Contract Transition-In/Out & FAR/DFARS Clause Flowdown Auditor."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v91_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_transition_clause_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            cur = c.execute("INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(1, 'DoD Cyber Ops TO-01', 'IDIQ', 12000000, 'Active')")
            cid = cur.lastrowid
            c.execute("INSERT INTO k_transition(contract_id, phase, milestone, owner, due, status, evidence) VALUES(?, 'Transition-In', 'Overdue ATO Package', 'ISSM', '2026-01-15', 'Open', '')", (cid,))
            c.execute("INSERT INTO k_transition(contract_id, phase, milestone, owner, due, status, evidence) VALUES(?, 'Transition-In', 'Kickoff Done No Proof', 'PM', '2026-01-05', 'Complete', '')", (cid,))
            cl_id = c.execute("INSERT INTO k_clauses(number, title, source, flowdown_required) VALUES('252.204-7012', 'Safeguarding CDI', 'DFARS', 1)").lastrowid
            c.execute("INSERT INTO k_contract_clauses(contract_id, clause_id) VALUES(?, ?)", (cid, cl_id))
            c.execute("INSERT INTO k_subs(contract_id, sub_uei, sub_name, value, flowdowns, status) VALUES(?, 'UEI999999999', 'Apex Sub LLC', 2000000, '[]', 'Active')", (cid,))

        r1 = cl.get(f"/api/v1/contracts/transition-clause-audit?contract_id={cid}")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["overdue_milestones"] == 1
        assert d1["summary"]["missing_evidence_count"] == 1
        assert d1["summary"]["mandatory_clause_flowdown_gaps"] == 1

        r2 = cl.get(f"/api/v1/contracts/transition-clause-audit?contract_id={cid}&format=markdown")
        assert r2.status_code == 200
        assert "Overdue ATO Package" in r2.text
        assert "252.204-7012" in r2.text
