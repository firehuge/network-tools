"""Tests for USAspending.gov v2 award/incumbent sync and GSA CALC+ v3 labor rate benchmarking."""
from app.p4 import opportunity_radar as orad


def test_usaspending_sync_offline_fixture(tmp_path):
    from app import db
    db.DB_PATH = str(tmp_path / "usa.db")
    db.init()

    def fake_fetch(url, payload):
        assert "usaspending.gov" in url
        return {
            "results": [
                {
                    "Award ID": "W91ZLK26F0001",
                    "Recipient Name": "EXAMPLE DEFENSE CORP",
                    "Award Amount": 14500000.0,
                    "Awarding Agency": "Department of Defense",
                    "Start Date": "2024-01-01",
                    "End Date": "2027-01-01",
                    "Description": "Enterprise Zero-Trust Network Modernization",
                    "generated_internal_id": "CONT_AWD_DEMO_001",
                }
            ]
        }

    res = orad.sync_usaspending_live(1, keyword="zero trust", limit=5, fetcher=fake_fetch)
    assert res["fetched"] == 1
    assert res["ingested"] == 1
    res2 = orad.sync_usaspending_live(1, keyword="zero trust", limit=5, fetcher=fake_fetch)
    assert res2["deduped"] == 1


def test_gsa_calc_sync_and_summary(tmp_path):
    from app import db
    db.DB_PATH = str(tmp_path / "calc.db")
    db.init()

    def fake_fetch(url, params):
        assert "api.gsa.gov" in url
        return {
            "hits": {
                "hits": [
                    {"_source": {"labor_category": "Cyber Analyst I", "vendor_name": "Alpha LLC", "current_price": 90.0, "education_level": "Bachelors", "min_years_experience": 2, "sin": "54151HACS", "idv_piid": "GS01"}},
                    {"_source": {"labor_category": "Cyber Architect", "vendor_name": "Beta LLC", "current_price": 190.0, "education_level": "Masters", "min_years_experience": 10, "sin": "54151HACS", "idv_piid": "GS02"}},
                    {"_source": {"labor_category": "Cyber Engineer II", "vendor_name": "Gamma LLC", "current_price": 140.0, "education_level": "Bachelors", "min_years_experience": 5, "sin": "54151HACS", "idv_piid": "GS03"}},
                ]
            }
        }

    res = orad.sync_gsa_calc_live(1, keyword="cybersecurity", limit=10, fetcher=fake_fetch)
    assert res["ok"] is True
    assert res["saved"] == 3
    sm = res["summary"]
    assert sm["count"] == 3
    assert sm["min_rate"] == 90.0
    assert sm["median_rate"] == 140.0
    assert sm["max_rate"] == 190.0
