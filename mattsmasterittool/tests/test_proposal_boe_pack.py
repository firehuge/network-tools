"""Tests for v0.81 Federal Register Rule Watch & 1-Click Proposal/BOE Evidence Pack."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_boe81_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.p4 import kcontracts as KC, apiq


def test_federal_register_and_proposal_boe_pack(monkeypatch):
    def fake_fr(path, timeout=20):
        assert path.startswith("/api/v1/documents.json")
        return {
            "count": 1,
            "results": [
                {
                    "document_number": "2025-17359",
                    "type": "Rule",
                    "title": "Defense Federal Acquisition Regulation Supplement: Assessing Contractor Implementation of Cybersecurity Requirements (CMMC)",
                    "publication_date": "2025-09-10",
                    "agencies": [{"name": "Department of Defense"}],
                    "abstract": "Final DFARS rule for CMMC 2.0.",
                    "html_url": "https://www.federalregister.gov/d/2025-17359",
                    "cfr_references": [{"title": 48, "part": 252}],
                }
            ],
        }

    monkeypatch.setattr(KC, "_fedreg_https_get_json", fake_fr)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})

    with TestClient(fastapi_app) as cl:
        r1 = cl.get("/api/v1/contracts/federal-register?refresh=1&term=FAR+DFARS+CMMC")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["count"] == 1
        assert d1["rules"][0]["document_number"] == "2025-17359"

        r2 = cl.get("/api/v1/contracts/proposal-boe-pack")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["checks_total"] == 8
        assert d2["summary"]["federal_register_rules"] >= 1
        assert isinstance(d2["readiness_score"], float)

        r3 = cl.get("/api/v1/contracts/proposal-boe-pack?format=markdown")
        assert r3.status_code == 200
        assert "Proposal & BOE Evidence Pack" in r3.text
        assert "2025-17359" in r3.text
