"""Tests for opt-in FIRST EPSS v1 exploit-probability enrichment in kev_priority."""
from __future__ import annotations

import httpx


def test_epss_off_by_default_and_batch_sync_enriches_kev(tmp_path, monkeypatch):
    import app.db as _db
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "epss.db"))
    _db.init()
    from app.p4 import kev_priority as KP
    KP.migrate()

    # Air-gap safety: disabled by default
    r0 = KP.sync_epss_scores(["CVE-2024-3400"], org_id=1, actor="tester")
    assert r0["ok"] is False and "disabled" in r0["error"]

    # Enable live feed for org 1 and seed one KEV + asset CVE
    with _db.conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO kev_feed_config(org_id, live_feed_enabled, updated_by, updated_at) VALUES(1, 1, 'tester', '2026-12-23T00:00:00Z')"
        )
        c.execute(
            "INSERT OR REPLACE INTO kev_catalog_entries(cve_id, vendor_project, product, vulnerability_name, due_date, known_ransomware_use) "
            "VALUES('CVE-2024-3400', 'Palo Alto Networks', 'PAN-OS', 'Command Injection', '2024-04-19', 'Known')"
        )
        c.execute("INSERT OR IGNORE INTO assets(id, org_id, name, type) VALUES(1, 1, 'fw-edge-01', 'firewall')")
        c.execute(
            "INSERT OR IGNORE INTO asset_cves(asset_id, cve_id, status) VALUES(1, 'CVE-2024-3400', 'open')"
        )
        c.commit()

    def handler(req: httpx.Request) -> httpx.Response:
        assert "api.first.org/data/v1/epss" in str(req.url)
        return httpx.Response(200, json={
            "status": "OK",
            "data": [
                {"cve": "CVE-2024-3400", "epss": "0.99999", "percentile": "1.00000", "date": "2026-12-23"},
            ],
        })

    r1 = KP.sync_epss_scores(["CVE-2024-3400", "NOT-A-CVE"], org_id=1, actor="tester", transport=httpx.MockTransport(handler))
    assert r1["ok"] is True and r1["synced"] == 1
    assert r1["scores"]["CVE-2024-3400"]["epss"] == 0.99999

    # Confirm build_kev_prioritization attaches epss_score + epss_percentile
    res = KP.load_org_kev_prioritization(1)
    assert len(res["items"]) == 1
    item = res["items"][0]
    assert item["cve_id"] == "CVE-2024-3400"
    assert item["epss_score"] == 0.99999
    assert item["epss_percentile"] == 1.0
