"""Tests for v0.79 Live eCFR Title 48 (FAR/DFARS) & Title 32 (CMMC/DoD) Regulatory Tracker."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_ecfr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.p4 import apiq, kcontracts as KC


SAMPLE_TITLES = {
    "titles": [
        {
            "number": 48,
            "name": "Federal Acquisition Regulations System",
            "latest_amended_on": "2026-11-19",
            "latest_issue_date": "2026-11-19",
            "up_to_date_as_of": "2026-12-22",
        },
        {
            "number": 32,
            "name": "National Defense",
            "latest_amended_on": "2026-12-17",
            "latest_issue_date": "2026-12-17",
            "up_to_date_as_of": "2026-12-22",
        },
    ]
}

SAMPLE_T48 = {
    "type": "title",
    "identifier": "48",
    "children": [
        {
            "type": "chapter",
            "identifier": "1",
            "label_description": "Federal Acquisition Regulation",
            "children": [
                {
                    "type": "part",
                    "identifier": "52",
                    "label_description": "Solicitation Provisions and Contract Clauses",
                    "children": [
                        {"type": "section", "identifier": "52.204-21"},
                        {"type": "section", "identifier": "52.215-1"},
                    ],
                },
                {
                    "type": "part",
                    "identifier": "99",
                    "label_description": "Part 99 [Reserved]",
                    "children": [],
                },
            ],
        },
        {
            "type": "chapter",
            "identifier": "2",
            "label_description": "Defense Acquisition Regulations System",
            "children": [
                {
                    "type": "part",
                    "identifier": "252",
                    "label_description": "Solicitation Provisions and Contract Clauses",
                    "children": [{"type": "section", "identifier": "252.204-7012"}],
                }
            ],
        },
    ],
}

SAMPLE_T32 = {
    "type": "title",
    "identifier": "32",
    "children": [
        {
            "type": "chapter",
            "identifier": "A",
            "label_description": "Department of Defense",
            "children": [
                {
                    "type": "part",
                    "identifier": "170",
                    "label_description": "Cybersecurity Maturity Model Certification (CMMC) Program",
                    "children": [
                        {"type": "section", "identifier": "170.1"},
                        {"type": "section", "identifier": "170.14"},
                    ],
                },
                {
                    "type": "part",
                    "identifier": "117",
                    "label_description": "National Industrial Security Program Operating Manual (NISPOM)",
                    "children": [{"type": "section", "identifier": "117.1"}],
                },
            ],
        }
    ],
}


def test_parse_ecfr_structure():
    ch48, parts48 = KC.parse_ecfr_structure(48, SAMPLE_T48)
    assert ch48 == 2
    assert len(parts48) == 2  # [Reserved] skipped
    p52 = next(p for p in parts48 if p["part_id"] == "52")
    assert p52["regulatory_family"] == "FAR"
    assert p52["is_key_govcon"] == 1
    assert p52["section_count"] == 2

    ch32, parts32 = KC.parse_ecfr_structure(32, SAMPLE_T32)
    assert ch32 == 1
    p170 = next(p for p in parts32 if p["part_id"] == "170")
    assert p170["regulatory_family"] == "CMMC (32 CFR 170)"
    assert p170["is_key_govcon"] == 1
    assert p170["section_count"] == 2


def test_sync_and_snapshot_and_api(monkeypatch):
    def fake_get(path, timeout=20):
        if path.endswith("titles.json"):
            return SAMPLE_TITLES
        if "title-48.json" in path:
            return SAMPLE_T48
        if "title-32.json" in path:
            return SAMPLE_T32
        raise AssertionError(f"unexpected path {path}")

    monkeypatch.setattr(KC, "_ecfr_https_get_json", fake_get)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "name": "test", "scopes": [scope]})

    with TestClient(fastapi_app) as client:
        res = KC.sync_ecfr_titles()
        assert len(res["synced_titles"]) == 2
        assert res["total_parts"] == 4

        snap = KC.ecfr_snapshot(title=32, key_only=True)
        assert snap["cached"] is True
        assert snap["summary"]["titles_tracked"] == 2
        assert len(snap["parts"]) == 2
        assert any(p["part_id"] == "170" for p in snap["parts"])

        r = client.get("/api/v1/contracts/ecfr?title=48&family=FAR")
        assert r.status_code == 200
        body = r.json()
        assert body["source"] == "www.ecfr.gov"
        assert len(body["parts"]) == 1
        assert body["parts"][0]["part_id"] == "52"

        r32 = client.get("/api/v1/contracts/ecfr?title=32&key_only=1")
        assert r32.status_code == 200
        assert any(p["part_id"] == "170" for p in r32.json()["parts"])
