from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, hr, tenancy
from app.main import user as main_user


def test_v2020_server_posture_590p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_590p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        with db.conn() as c:
            c.execute("INSERT INTO findings_daily(day, severity, kind, n) VALUES (?, ?, ?, ?)", ("2026-12-25", "bogus", "vuln", -3))
            c.execute(
                "INSERT INTO flow_conv(minute, exporter, src, dst, proto, port, bytes, pkts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("2026-12-25T12:00", "192.0.2.1", "192.0.2.10", "198.51.100.20", 6, 70000, -10, 1),
            )
            c.execute(
                "INSERT INTO flow_ctr(minute, exporter, ifindex, in_bps, out_bps, speed) VALUES (?, ?, ?, ?, ?, ?)",
                ("2026-12-25T12:00", "192.0.2.1", 1, -50.0, 10.0, 1000),
            )
            c.execute(
                "INSERT INTO flow_if(minute, exporter, ifindex, dir, bytes, pkts) VALUES (?, ?, ?, ?, ?, ?)",
                ("2026-12-25T12:00", "192.0.2.1", 1, "sideways", -5, 1),
            )
            c.execute("INSERT INTO flow_ifnames(exporter, ifindex, name) VALUES (?, ?, ?)", ("192.0.2.1", -1, ""))
            c.execute("INSERT INTO form_versions(catalog_id, fields, who, ts) VALUES (?, ?, ?, ?)", (None, "{bad-json", "", ""))
            c.execute("INSERT INTO hr_activity(case_id, ts, who, action_enc) VALUES (?, ?, ?, ?)", (None, "", "", ""))
            c.execute("INSERT INTO hr_notes(case_id, author, ts, note_enc, visibility) VALUES (?, ?, ?, ?, ?)", (None, "", "", "", "public"))
            c.execute(
                "INSERT INTO iface_stats(asset_id, ts, if_index, name, admin, oper, in_util, out_util, in_err, out_err, in_disc, out_disc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (1, "2026-12-25T12:00", 1, "eth0", "up", "down", 150.0, 10.0, -1, 0, 0, 0),
            )
            c.execute(
                "INSERT INTO intel_awards(org_id, source, award_id, recipient_name, obligated, potential_value, sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (1, "import", "AWD-590-1", "", -100.0, 50.0, ""),
            )

        endpoints = [
            ("/api/v1/compliance/server-findings-daily-audit", "server_findings_daily", "FINDINGS_DAILY_NEG_COUNT"),
            ("/api/v1/compliance/server-flow-conv-audit", "server_flow_conv", "FLOW_CONV_NEG_COUNTER"),
            ("/api/v1/compliance/server-flow-ctr-audit", "server_flow_ctr", "FLOW_CTR_NEG_RATE"),
            ("/api/v1/compliance/server-flow-if-audit", "server_flow_if", "FLOW_IF_NEG_VOLUME"),
            ("/api/v1/compliance/server-flow-ifnames-audit", "server_flow_ifnames", "FLOW_IFNAME_NEG_INDEX"),
            ("/api/v1/compliance/server-form-versions-audit", "server_form_versions", "FORM_VER_CORRUPT_JSON"),
            ("/api/v1/compliance/server-hr-activity-audit", "server_hr_activity", "HR_ACT_ORPHAN_CASE"),
            ("/api/v1/compliance/server-hr-notes-audit", "server_hr_notes", "HR_NOTE_BAD_VISIBILITY"),
            ("/api/v1/compliance/server-iface-stats-audit", "server_iface_stats", "IFACE_BAD_UTIL"),
            ("/api/v1/compliance/server-intel-awards-audit", "server_intel_awards", "INTEL_AWARD_NEG_VALUE"),
        ]
        for path, pillar, expected_code in endpoints:
            if pillar in ("server_hr_activity", "server_hr_notes"):
                assert client.get(path).status_code == 401
                hr_user = {"username": "svc-hr", "group_list": ["HR"]}
                monkeypatch.setattr(hr, "user", lambda request: hr_user)
                try:
                    r = client.get(path)
                    assert r.status_code == 200, (path, r.text)
                    assert r.json()["pillar"] == pillar
                    assert expected_code in {f["code"] for f in r.json()["findings"]}
                    rmd = client.get(f"{path}?format=md")
                    assert rmd.status_code == 200
                    assert expected_code in rmd.text
                finally:
                    monkeypatch.setattr(hr, "user", main_user)
                continue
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
        assert rollup["summary"]["pillars_total"] >= 590
        names = {p["key"] for p in rollup["pillars"]}
        for _, pillar, _ in endpoints:
            if pillar in ("server_hr_activity", "server_hr_notes"):
                assert pillar not in names
            else:
                assert pillar in names
