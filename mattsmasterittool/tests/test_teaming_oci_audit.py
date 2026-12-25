"""Tests for v0.87 Teaming Agreement, FAR 52.219-14 Workshare & FAR 9.5 OCI Auditor."""
import datetime as dt
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_ta87_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def test_teaming_workshare_and_oci_audit(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
    today = dt.datetime.now(dt.timezone.utc).date()
    recent = (today - dt.timedelta(days=10)).isoformat()
    exp_soon = (today + dt.timedelta(days=20)).isoformat()

    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute(
                "INSERT INTO teaming(org_id, partner_uei, partner_name, opp_id, kind, role, workshare_pct, sb_category, exclusivity, signed_date, expires, status, exclusion_checked_ts) "
                "VALUES(1, 'K9M4X7N2P8Q1', 'Apex Cyber Solutions LLC', 77, 'Teaming agreement', 'Sub', '35.0', 'SDVOSB', 'Exclusive', '2026-06-01', ?, 'Active', ?)",
                (exp_soon, recent),
            )
            c.execute(
                "INSERT INTO teaming(org_id, partner_uei, partner_name, opp_id, kind, role, workshare_pct, sb_category, exclusivity, signed_date, expires, status, exclusion_checked_ts) "
                "VALUES(1, 'BAD', 'OverShare Partner LLC', 77, 'Teaming agreement', 'Sub', '25.0', 'WOSB', 'Non-exclusive', '', '2028-01-01', 'Active', '')",
            )

        r1 = cl.get("/api/v1/contracts/teaming-oci-audit?opp_id=77")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["summary"]["active_agreements"] == 2
        assert d1["summary"]["workshare_alerts"] == 1
        assert d1["summary"]["findings_count"] >= 3

        r2 = cl.get("/api/v1/contracts/teaming-oci-audit?opp_id=77&format=markdown")
        assert r2.status_code == 200
        assert "FAR 52.219-14" in r2.text
        assert "OverShare Partner LLC" in r2.text
