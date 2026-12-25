from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v2030_server_posture_600p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_600p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        with db.conn() as c:
            c.execute(
                "INSERT INTO intel_fx_rates_cache(record_date, country_currency_desc, currency, exchange_rate, fetched_ts, source) VALUES (?, ?, ?, ?, ?, ?)",
                ("2026-12-25", "Example-Coin", "", 0.0, "", ""),
            )
            c.execute(
                "INSERT INTO intel_sec_edgar_cache(ticker, cik, company_name, recent_filings_json, fetched_ts) VALUES (?, ?, ?, ?, ?)",
                ("EXMP", "", "", "{bad-json", ""),
            )
            c.execute(
                "INSERT INTO intel_toptier_agencies_cache(toptier_code, agency_name, budget_authority_amount, outlay_amount, percentage_of_total_budget, fetched_ts) VALUES (?, ?, ?, ?, ?, ?)",
                ("099", "", -10.0, 0.0, 0.0, ""),
            )
            c.execute("INSERT INTO intel_watch(org_id, kind, ref, owner, created_ts) VALUES (?, ?, ?, ?, ?)", (1, "", "ref-1", "", ""))
            c.execute(
                "INSERT INTO ipam_dhcp_leases(ip, vrf, mac, state, source, imported) VALUES (?, ?, ?, ?, ?, ?)",
                ("192.0.2.55", "global", "", "bogus", "", ""),
            )
            c.execute(
                "INSERT INTO ipam_dhcp_scopes(subnet_id, start_ip, end_ip, server, name) VALUES (?, ?, ?, ?, ?)",
                (None, "", "", "", ""),
            )
            c.execute("INSERT INTO itential_replays(org_id, sig_hash, idem_key, ts) VALUES (?, ?, ?, ?)", (1, "", "", -1.0))
            c.execute(
                "INSERT INTO itil_iso20k_assessments(org_id, framework, item_code, owner_group, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                (1, "ISO20000", "", "", "", ""),
            )
            c.execute("INSERT INTO itsm_events(kind, ref_id, ts, actor, field) VALUES (?, ?, ?, ?, ?)", ("", 1, "", "", ""))
            c.execute("INSERT INTO itsm_seq(prefix, n) VALUES (?, ?)", ("INC-", -2))

        endpoints = [
            ("/api/v1/compliance/server-intel-fx-rates-cache-audit", "server_intel_fx_rates_cache", "FX_CACHE_BAD_RATE"),
            ("/api/v1/compliance/server-intel-sec-edgar-cache-audit", "server_intel_sec_edgar_cache", "EDGAR_CACHE_CORRUPT_JSON"),
            ("/api/v1/compliance/server-intel-toptier-agencies-cache-audit", "server_intel_toptier_agencies_cache", "AGENCY_CACHE_NEG_METRIC"),
            ("/api/v1/compliance/server-intel-watch-audit", "server_intel_watch", "INTEL_WATCH_BLANK_TARGET"),
            ("/api/v1/compliance/server-ipam-dhcp-leases-audit", "server_ipam_dhcp_leases", "DHCP_LEASE_MISSING_BINDING"),
            ("/api/v1/compliance/server-ipam-dhcp-scopes-audit", "server_ipam_dhcp_scopes", "DHCP_SCOPE_ORPHAN_SUBNET"),
            ("/api/v1/compliance/server-itential-replays-audit", "server_itential_replays", "ITENTIAL_REPLAY_BAD_TS"),
            ("/api/v1/compliance/server-itil-iso20k-assessments-audit", "server_itil_iso20k_assessments", "ISO20K_BLANK_REF"),
            ("/api/v1/compliance/server-itsm-events-audit", "server_itsm_events", "ITSM_EVENT_MISSING_CORE"),
            ("/api/v1/compliance/server-itsm-seq-audit", "server_itsm_seq", "ITSM_SEQ_NEG_COUNTER"),
        ]
        for path, pillar, expected_code in endpoints:
            r = client.get(path)
            assert r.status_code == 200, (path, r.text)
            j = r.json()
            assert j["pillar"] == pillar
            assert j["summary"]["findings_count"] >= 1
            codes = {f["code"] for f in j["findings"]}
            assert expected_code in codes, (path, codes)

            rmd = client.get(f"{path}?format=md")
            assert rmd.status_code == 200
            assert expected_code in rmd.text

        rollup = grc.audit_enterprise_server_posture()
        assert rollup["summary"]["pillars_total"] >= 600
        names = {p["key"] for p in rollup["pillars"]}
        for _, pillar, _ in endpoints:
            assert pillar in names
