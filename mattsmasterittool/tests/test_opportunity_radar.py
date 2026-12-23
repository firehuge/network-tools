"""Tests for Opportunity Radar & Watchlist (/business/opportunity-radar + /api/v1/opportunity-radar)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import tempfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def app_ctx(monkeypatch, tmp_path):
    db_path = str(tmp_path / "mmit_opp_radar.db")
    monkeypatch.setenv("MMIT_DB", db_path)
    monkeypatch.setenv("ITOPS_DB", db_path)
    from app import db as _db
    monkeypatch.setattr(_db, "DB", db_path, raising=False)
    monkeypatch.setattr(_db, "PATH", db_path, raising=False)
    from app import main as _main
    from app.p4 import opportunity_radar as opr
    from app.p4 import proposals as prop_mod
    from app.p4 import bdcapture as bd_mod
    from app.p4 import rfpshred as rfp_mod
    from app.p4 import propcontent as pc_mod
    from app.p4 import pricing as pr_mod
    from app.p4 import apiq as _apiq

    _db.init()
    with _db.conn() as c:
        for mod in (prop_mod, bd_mod, rfp_mod, pc_mod, pr_mod, opr):
            if hasattr(mod, "SCHEMA"):
                c.executescript(mod.SCHEMA)
        # Ensure org 1 and org 2 exist
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Corp')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta LLC')")
        for tbl in ('opp_radar_events', 'opp_radar_items', 'opp_radar_sources', 'opp_radar_watchlists'):
            c.execute(f'DELETE FROM {tbl}')
        # Seed a Proposal Library item in org 1 for E-04 matching
        c.execute(
            "INSERT INTO lib_items(org_id, title, kind, body, status, owner, ts) VALUES(1, 'Zero Trust Firewall Modernization Past Performance', 'Past performance', 'Deployed NGFW across 40 sites', 'Approved', 'admin', '2026-12-01T00:00:00Z')"
        )
    client = TestClient(_main.app)
    return {"client": client, "db": _db, "opr": opr, "apiq": _apiq}


def _issue_api_token(db_mod, scopes: str, org_id: int = 1, name: str = "radar-test") -> str:
    import time
    raw = f"mmit_test_{name}_{org_id}_{scopes}".replace(":", "_").replace(",", "_").replace(" ", "_")
    h = hashlib.sha256(raw.encode()).hexdigest()
    with db_mod.conn() as c:
        c.execute(
            "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
            (h, f"cli-{name}", org_id, scopes.replace(",", " "), time.time() + 3600),
        )
    return raw


def test_parsers_and_xxe_safety(app_ctx):
    opr = app_ctx["opr"]

    sam_payload = {
        "opportunitiesData": [
            {
                "noticeId": "SAM-9001",
                "solicitationNumber": "70RTAC26R00000099",
                "title": "Enterprise Zero Trust Firewall Operations",
                "type": "Solicitation",
                "fullParentPathName": "DEPT OF HOMELAND SECURITY.CISA",
                "naicsCode": "541512",
                "classificationCode": "D310",
                "typeOfSetAsideDescription": "Total Small Business Set-Aside",
                "placeOfPerformance": {"state": {"code": "MD"}},
                "postedDate": "2026-12-10",
                "responseDeadLine": "2027-01-15",
                "uiLink": "https://sam.gov/opp/SAM-9001/view",
                "description": "Manage enterprise firewalls and SOC telemetry.",
            }
        ]
    }
    sam_items = opr.parse_sam_gov_payload(sam_payload)
    assert len(sam_items) == 1
    assert sam_items[0]["jurisdiction"] == "federal"
    assert sam_items[0]["notice_type"] == "RFP"
    assert sam_items[0]["state"] == "MD"
    assert sam_items[0]["naics"] == "541512"

    sled_payload = {
        "results": [
            {
                "id": "CA-5501",
                "rfp_number": "TX-DIR-2026-RFI-08",
                "title": "Statewide Managed SOC & Firewall RFI",
                "jurisdiction": "state",
                "type": "RFI",
                "agency": "Texas DIR",
                "state": "TX",
                "naics": "541512",
                "estimated_value": 4500000,
                "due_date": "2027-01-20",
            }
        ]
    }
    sled_items = opr.parse_sled_json_payload(sled_payload, provider="ContractAtlas", source_kind="byok_aggregator")
    assert len(sled_items) == 1
    assert sled_items[0]["jurisdiction"] == "state"
    assert sled_items[0]["notice_type"] == "RFI"
    assert sled_items[0]["provider"] == "ContractAtlas"

    csv_text = "title,solicitation_no,jurisdiction,notice_type,agency,state,naics,est_value,response_due\nCity Network Refresh,CITY-2026-01,local,RFP,City of Austin,TX,541512,750000,2027-02-01\n"
    csv_items = opr.parse_csv_payload(csv_text)
    assert len(csv_items) == 1
    assert csv_items[0]["jurisdiction"] == "local"
    assert csv_items[0]["est_value"] == 750000.0

    rss_text = """<?xml version="1.0"?><rss version="2.0"><channel><item>
      <title>RFP-2026-77 Municipal Cloud Backup</title>
      <link>https://example.gov/rfp/77</link>
      <guid>rss-77</guid>
      <description>Offsite immutable backup RFP</description>
    </item></channel></rss>"""
    rss_items = opr.parse_rss_payload(rss_text, default_jurisdiction="local")
    assert len(rss_items) == 1
    assert rss_items[0]["solicitation_no"] == "RFP-2026-77"

    with pytest.raises(ValueError, match="DOCTYPE"):
        opr.parse_rss_payload("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><rss/>")


def test_watchlists_fit_scoring_dedup_and_deadlines(app_ctx):
    opr = app_ctx["opr"]
    today = dt.datetime.now(dt.timezone.utc).date()
    due_5d = (today + dt.timedelta(days=5)).isoformat()
    due_20d = (today + dt.timedelta(days=20)).isoformat()
    overdue_d = (today - dt.timedelta(days=3)).isoformat()

    wl = opr.create_watchlist(
        1,
        name="Federal & TX Cyber",
        jurisdiction="all",
        naics_codes="541512,541519",
        keywords="firewall,zero trust,soc",
        states="MD,TX",
        set_asides="Small Business",
        min_fit_score=60,
        actor="admin",
    )
    assert wl["id"] > 0

    item_payload = {
        "solicitation_no": "70RTAC26R00000099",
        "title": "Enterprise Zero Trust Firewall Operations",
        "jurisdiction": "federal",
        "notice_type": "RFP",
        "agency": "DHS CISA",
        "state": "MD",
        "naics": "541512",
        "set_aside": "Total Small Business Set-Aside",
        "est_value": 2500000,
        "response_due": due_5d,
        "summary": "Zero trust firewall and SOC monitoring",
    }
    rec1, dup1 = opr.ingest_opportunity_item(1, item_payload, actor="admin")
    assert dup1 is False
    assert rec1["fit_score"] >= 75
    assert rec1["fit_tier"] == "Strong Fit"
    assert rec1["deadline_bucket"] == "due_7d"
    assert "Federal & TX Cyber" in rec1["matched_watchlists"]

    # Re-ingest same solicitation -> deduplicates cleanly in place
    rec2, dup2 = opr.ingest_opportunity_item(1, {**item_payload, "est_value": 3000000}, actor="admin")
    assert dup2 is True
    assert rec2["id"] == rec1["id"]
    assert rec2["est_value"] == 3000000.0

    # Add overdue and due_30d items
    opr.ingest_opportunity_item(1, {"title": "Late RFI", "solicitation_no": "RFI-LATE", "notice_type": "RFI", "response_due": overdue_d}, actor="admin")
    opr.ingest_opportunity_item(1, {"title": "State SOC RFI", "solicitation_no": "SLED-20", "jurisdiction": "state", "notice_type": "RFI", "state": "TX", "naics": "541512", "response_due": due_20d}, actor="admin")

    # Org 2 isolation check
    opr.ingest_opportunity_item(2, {"title": "Org 2 Secret Bid", "solicitation_no": "ORG2-99"}, actor="admin")
    org1_list = opr.list_radar_items({1}, target_org=1)
    assert org1_list["summary"]["total"] == 3
    assert org1_list["summary"]["due_7d"] == 1
    assert org1_list["summary"]["due_30d"] == 1
    assert org1_list["summary"]["overdue"] == 1
    assert all(r["org_id"] == 1 for r in org1_list["records"])

    # Attach USAspending incumbent & verify recompete flag
    pop_soon = (today + dt.timedelta(days=120)).isoformat()
    inc = opr.attach_incumbent_data(
        1,
        rec1["id"],
        incumbent_vendor="Acme Cyber Solutions",
        incumbent_award_id="CONT_AWD_70RTAC21F001",
        incumbent_obligated=2100000,
        incumbent_pop_end=pop_soon,
        actor="admin",
    )
    assert inc["incumbent_vendor"] == "Acme Cyber Solutions"
    assert inc["recompete_flag"] is True


def test_promote_to_capture_and_exports(app_ctx):
    opr = app_ctx["opr"]
    db = app_ctx["db"]

    rec, _ = opr.ingest_opportunity_item(
        1,
        {
            "solicitation_no": "RFP-CYBER-2026",
            "title": "Zero Trust Firewall Modernization",
            "jurisdiction": "federal",
            "notice_type": "RFP",
            "agency": "GSA",
            "state": "MD",
            "naics": "541512",
            "est_value": 1800000,
            "response_due": "2027-02-15",
            "summary": "The contractor shall modernize perimeter firewalls.",
            "incumbent_vendor": "Legacy Net Corp",
            "incumbent_award_id": "GS-35F-0001",
        },
        actor="admin",
    )

    # Human bid decision
    decided = opr.record_bid_decision(1, rec["id"], decision="go", rationale="Strong NAICS and past performance fit", actor="alice")
    assert decided["bid_decision"] == "go"
    assert decided["status"] == "go"

    # 1-click Promote to Capture (E-03, E-04, E-05)
    promo = opr.promote_to_capture(1, rec["id"], actor="alice")
    assert promo["already_promoted"] is False
    assert promo["opp_id"] > 0
    assert promo["doc_id"] > 0
    assert promo["price_model_id"] > 0
    assert len(promo["library_matches"]) >= 1
    assert promo["links"]["rfp_shred"] == f"/proposals/{promo['opp_id']}/shred"
    assert promo["links"]["pricing_boe"] == f"/proposals/{promo['opp_id']}/price"

    # Verify rows actually exist in bd_opps, bd_capture_plan, bd_documents, price_models
    with db.conn() as c:
        assert c.execute("SELECT stage FROM bd_opps WHERE id=?", (promo["opp_id"],)).fetchone()["stage"] == "Qualified"
        assert c.execute("SELECT opp_id FROM bd_capture_plan WHERE opp_id=?", (promo["opp_id"],)).fetchone() is not None
        assert c.execute("SELECT id FROM bd_documents WHERE id=?", (promo["doc_id"],)).fetchone() is not None
        assert c.execute("SELECT status FROM price_models WHERE id=?", (promo["price_model_id"],)).fetchone()["status"] == "Draft"

    # Re-promoting is 100% idempotent
    promo2 = opr.promote_to_capture(1, rec["id"], actor="alice")
    assert promo2["already_promoted"] is True
    assert promo2["opp_id"] == promo["opp_id"]

    # Formula-safe CSV export neutralizes leading '='
    opr.ingest_opportunity_item(1, {"title": "=cmd|' /C calc'!A0", "solicitation_no": "CSV-INJ"}, actor="admin")
    listing = opr.list_radar_items({1}, target_org=1)
    csv_out = opr.export_csv_bytes(listing["records"]).decode("utf-8")
    assert "'=cmd|" in csv_out

    # Canonical SHA-256 JSON export
    jb = opr.export_json_bundle(1, listing["records"], listing["summary"])
    assert len(jb["sha256"]) == 64


def test_api_v1_opportunity_radar_rbac_tenancy_and_guards(app_ctx):
    client = app_ctx["client"]
    db = app_ctx["db"]

    tok_read = _issue_api_token(db, "proposals:read", org_id=1, name="ro")
    tok_write = _issue_api_token(db, "proposals:read,proposals:write", org_id=1, name="rw")

    # Read token cannot POST
    r_forbid = client.post(
        "/api/v1/opportunity-radar",
        headers={"Authorization": f"Bearer {tok_read}"},
        json={"title": "Unauthorized Write"},
    )
    assert r_forbid.status_code == 403

    # Human-in-UI guard blocks API bid_decision='go'
    r_human = client.post(
        "/api/v1/opportunity-radar",
        headers={"Authorization": f"Bearer {tok_write}"},
        json={"title": "Human Guard Test", "bid_decision": "go"},
    )
    assert r_human.status_code == 403
    assert "human_approval_required" in r_human.text

    # Create watchlist via API
    r_wl = client.post(
        "/api/v1/opportunity-radar/watchlists",
        headers={"Authorization": f"Bearer {tok_write}"},
        json={"name": "API Cyber Watchlist", "naics_codes": "541512", "keywords": "network,firewall"},
    )
    assert r_wl.status_code == 201

    # Ingest via API with Idempotency-Key
    r_in1 = client.post(
        "/api/v1/opportunity-radar",
        headers={"Authorization": f"Bearer {tok_write}", "Idempotency-Key": "idem-radar-001"},
        json={"title": "API Network Firewall RFP", "solicitation_no": "API-RFP-1", "naics": "541512"},
    )
    assert r_in1.status_code == 201
    item_id = r_in1.json()["item"]["id"]

    # Replay with same Idempotency-Key returns 200 replayed=True
    r_in2 = client.post(
        "/api/v1/opportunity-radar",
        headers={"Authorization": f"Bearer {tok_write}", "Idempotency-Key": "idem-radar-001"},
        json={"title": "API Network Firewall RFP", "solicitation_no": "API-RFP-1", "naics": "541512"},
    )
    assert r_in2.status_code == 200
    assert r_in2.json()["replayed"] is True

    # GET list returns summary + items
    r_get = client.get("/api/v1/opportunity-radar", headers={"Authorization": f"Bearer {tok_read}"})
    assert r_get.status_code == 200
    body = r_get.json()
    assert body["summary"]["total"] == 1
    assert len(body["items"]) == 1

    # Cross-org access denied
    r_org2 = client.get("/api/v1/opportunity-radar?org_id=2", headers={"Authorization": f"Bearer {tok_read}"})
    assert r_org2.status_code == 403

    # Promote via API
    r_pro = client.post(
        f"/api/v1/opportunity-radar/{item_id}/promote",
        headers={"Authorization": f"Bearer {tok_write}"},
        json={"owner": "admin"},
    )
    assert r_pro.status_code == 201
    assert r_pro.json()["opp_id"] > 0
