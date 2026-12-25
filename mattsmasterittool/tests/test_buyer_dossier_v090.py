"""Tests for v0.90 Unified Executive Buyer & Audit Readiness Dossier."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v90_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.p4 import apiq


def test_buyer_readiness_dossier(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    with TestClient(fastapi_app) as cl:
        r1 = cl.get("/api/v1/exec/buyer-readiness-dossier?seats=30&firewalls=12&servers=80")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["release_baseline"] == "0.90.0-beta.1"
        assert d1["overall_readiness_grade"] in ("A", "B", "C", "D", "F")
        assert set(d1["pillars"].keys()) == {
            "govcon_exec_scorecard",
            "capture_roi",
            "vehicle_ceilings",
            "teaming_oci",
            "enterprise_tco",
        }
        assert len(d1["standards_coverage"]) >= 5

        r2 = cl.get("/api/v1/exec/buyer-readiness-dossier?format=markdown")
        assert r2.status_code == 200
        assert "Executive Buyer & Audit Readiness Dossier" in r2.text
        assert "Tool-Consolidation TCO Savings" in r2.text
