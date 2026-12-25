from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v2040_server_posture_610p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_610p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        with db.conn() as c:
            c.execute("INSERT INTO lcat_requirements(org_id, lcat, min_years, required_certs) VALUES (?, ?, ?, ?)", (1, "", -1, "{bad"))
            c.execute("INSERT INTO lib_items(org_id, title, tags, owner, version, status, approved_by) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, "", "{bad", "", 0, "Approved", ""))
            c.execute("INSERT INTO lib_usage(org_id, item_id, version, opp_id, inserted_by, ts) VALUES (?, ?, ?, ?, ?, ?)", (1, 1, 0, 1, "", ""))
            c.execute("INSERT INTO lib_versions(org_id, item_id, version, title, tags, edited_by, ts) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 1, 0, "", "{bad", "", ""))
            c.execute("INSERT INTO lifecycle_settings(k, v) VALUES (?, ?)", ("retention_days", ""))
            c.execute("INSERT INTO mir_dls(source, name, emails) VALUES (?, ?, ?)", ("", "", ""))
            c.execute("INSERT INTO mir_versions(mir_id, subject, who, ts) VALUES (?, ?, ?, ?)", (None, "", "", ""))
            c.execute("INSERT INTO mk_networks(conn_id, network_id, name, wireless_json, firmware_json, updated) VALUES (?, ?, ?, ?, ?, ?)", (1, "N_1", "", "{bad", "", ""))
            c.execute("INSERT INTO ms_schedules(kind, enabled, offsets, after_mode, updated_by, updated_ts) VALUES (?, ?, ?, ?, ?, ?)", ("renewal", 1, "", "bogus", "", ""))
            c.execute("INSERT INTO net_intel_cloud_prefixes(provider, cidr, ip_version, updated_at) VALUES (?, ?, ?, ?)", ("example-cloud", "192.0.2.0/24", 9, ""))

        endpoints = [
            ("/api/v1/compliance/server-lcat-requirements-audit", "server_lcat_requirements", "LCAT_REQ_CORRUPT_CERTS"),
            ("/api/v1/compliance/server-lib-items-audit", "server_lib_items", "LIB_ITEM_CORRUPT_TAGS"),
            ("/api/v1/compliance/server-lib-usage-audit", "server_lib_usage", "LIB_USAGE_BAD_VERSION"),
            ("/api/v1/compliance/server-lib-versions-audit", "server_lib_versions", "LIB_VER_CORRUPT_TAGS"),
            ("/api/v1/compliance/server-lifecycle-settings-audit", "server_lifecycle_settings", "LIFECYCLE_SET_EMPTY_VAL"),
            ("/api/v1/compliance/server-mir-dls-audit", "server_mir_dls", "MIR_DL_EMPTY_RECIPIENTS"),
            ("/api/v1/compliance/server-mir-versions-audit", "server_mir_versions", "MIR_VER_ORPHAN"),
            ("/api/v1/compliance/server-mk-networks-audit", "server_mk_networks", "MK_NET_CORRUPT_JSON"),
            ("/api/v1/compliance/server-ms-schedules-audit", "server_ms_schedules", "MS_SCHED_BAD_MODE"),
            ("/api/v1/compliance/server-net-intel-cloud-prefixes-audit", "server_net_intel_cloud_prefixes", "CLOUD_PREFIX_BAD_IPVER"),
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
        assert rollup["summary"]["pillars_total"] >= 610
        names = {p["key"] for p in rollup["pillars"]}
        for _, pillar, _ in endpoints:
            assert pillar in names
