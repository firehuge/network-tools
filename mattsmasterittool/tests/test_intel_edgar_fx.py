"""Tests for v0.80 SEC EDGAR, USAspending Toptier Agencies, & US Treasury FX Rates."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_intel80_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.p4 import intel as INT, tenancy as ten


def test_edgar_agencies_fx_api(monkeypatch):
    def fake_get(host, path, timeout=20, user_agent="test"):
        if host == "www.sec.gov" and "company_tickers.json" in path:
            return {"0": {"cik_str": 936468, "ticker": "LMT", "title": "LOCKHEED MARTIN CORP"}}
        if host == "data.sec.gov" and "CIK0000936468.json" in path:
            return {
                "name": "LOCKHEED MARTIN CORP",
                "sicDescription": "GUIDED MISSILES & SPACE VEHICLES & PARTS",
                "stateOfIncorporation": "MD",
                "fiscalYearEnd": "1231",
                "filings": {
                    "recent": {
                        "form": ["10-K", "8-K"],
                        "filingDate": ["2026-01-28", "2026-03-10"],
                        "accessionNumber": ["0000936468-26-000012", "0000936468-26-000025"],
                        "primaryDocument": ["lmt-20251231.htm", "lmt-8k.htm"],
                    }
                },
            }
        if host == "api.usaspending.gov" and "toptier_agencies" in path:
            return {
                "results": [
                    {
                        "toptier_code": "097",
                        "abbreviation": "DOD",
                        "agency_name": "Department of Defense",
                        "budget_authority_amount": 1420000000000.0,
                        "outlay_amount": 885000000000.0,
                        "percentage_of_total_budget_authority": 0.145,
                        "congressional_justification_url": "https://comptroller.defense.gov/",
                    }
                ]
            }
        if host == "api.fiscaldata.treasury.gov" and "rates_of_exchange" in path:
            return {
                "data": [
                    {
                        "record_date": "2026-09-30",
                        "country_currency_desc": "Euro Zone-Euro",
                        "country": "Euro Zone",
                        "currency": "Euro",
                        "exchange_rate": "0.912",
                    }
                ]
            }
        raise AssertionError(f"unexpected {host}{path}")

    monkeypatch.setattr(INT, "_pinned_https_get_json", fake_get)
    monkeypatch.setattr(ten, "api_auth", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})

    with TestClient(fastapi_app) as cl:
        r1 = cl.get("/api/v1/intel/edgar?ticker=LMT&refresh=1")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["count"] == 1
        assert d1["companies"][0]["cik"] == "0000936468"
        assert len(d1["companies"][0]["recent_filings"]) == 2

        r2 = cl.get("/api/v1/intel/agencies?q=Defense&refresh=1")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["count"] == 1
        assert d2["agencies"][0]["abbreviation"] == "DOD"

        r3 = cl.get("/api/v1/intel/fx-rates?country=Euro&amount_usd=100000&refresh=1")
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["count"] == 1
        assert d3["rates"][0]["converted_amount"] == 91200.0
