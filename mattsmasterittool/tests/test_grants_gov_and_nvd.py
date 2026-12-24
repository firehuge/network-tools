from app import cve, db
from app.p4 import opportunity_radar as orad


SAMPLE_GRANTS_PAYLOAD = {
    "errorcode": 0,
    "msg": "Success",
    "data": {
        "hitCount": 2,
        "oppHits": [
            {
                "id": "359101",
                "number": "DHS-26-CISA-001",
                "title": "State and Local Cybersecurity Infrastructure Grant",
                "agencyCode": "DHS",
                "agencyName": "Department of Homeland Security",
                "openDate": "12/01/2026",
                "closeDate": "03/15/2027",
                "oppStatus": "posted",
                "docType": "synopsis",
                "alnist": ["97.137"],
            },
            {
                "id": "359102",
                "number": "NSF-26-502",
                "title": "Zero Trust Network Research Award",
                "agencyCode": "NSF",
                "agencyName": "National Science Foundation",
                "openDate": "12/10/2026",
                "closeDate": "04/01/2027",
                "oppStatus": "posted",
                "docType": "synopsis",
                "alnist": ["47.070"],
            },
        ],
    },
}


def test_parse_and_sync_grants_gov_offline_and_dedup(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "grants.db"))
    db.init()
    parsed = orad.parse_grants_gov_payload(SAMPLE_GRANTS_PAYLOAD)
    assert len(parsed) == 2
    assert parsed[0]["source_kind"] == "grants_gov"
    assert parsed[0]["provider"] == "Grants.gov"
    assert parsed[0]["notice_type"] == "Grant"
    assert parsed[0]["response_due"] == "2027-03-15"
    assert parsed[0]["url"] == "https://www.grants.gov/search-results-detail/359101"

    res1 = orad.sync_grants_gov_live(
        1,
        keyword="cybersecurity",
        rows=10,
        actor="tester",
        fetch=lambda body: SAMPLE_GRANTS_PAYLOAD,
    )
    assert res1["hit_count"] == 2
    assert res1["fetched"] == 2
    assert res1["ingested"] == 2
    assert res1["deduped"] == 0

    res2 = orad.sync_grants_gov_live(
        1,
        keyword="cybersecurity",
        rows=10,
        actor="tester",
        fetch=lambda body: SAMPLE_GRANTS_PAYLOAD,
    )
    assert res2["ingested"] == 0
    assert res2["deduped"] == 2


def test_resolve_nvd_api_key_precedence(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "nvd.db"))
    db.init()
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    db.ex("DELETE FROM settings WHERE k='nvd_api_key'")
    assert cve.resolve_nvd_api_key() is None

    monkeypatch.setenv("NVD_API_KEY", "env-sample-key")
    assert cve.resolve_nvd_api_key() == "env-sample-key"

    db.ex("INSERT OR REPLACE INTO settings(k,v) VALUES('nvd_api_key','db-sample-key')")
    assert cve.resolve_nvd_api_key() == "db-sample-key"
    assert cve.resolve_nvd_api_key("explicit-sample-key") == "explicit-sample-key"
