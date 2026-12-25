from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v2000_server_posture_580p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_580p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        with db.conn() as c:
            c.execute(
                "INSERT INTO cpe_cache(cpe, fetched, cves) VALUES (?, ?, ?)",
                ("cpe:2.3:a:example:svc:1.0:*:*:*:*:*:*:*", "", "{bad-json"),
            )
            c.execute(
                "INSERT INTO fin_order_lines(order_id, description, qty, unit_cost, received_qty, fin_class) VALUES (?, ?, ?, ?, ?, ?)",
                (101, "", 0, -5.0, 2, ""),
            )
            c.execute(
                "INSERT INTO fin_policy(org_id, min_amount, max_amount, category, steps, active) VALUES (?, ?, ?, ?, ?, ?)",
                (1, 5000.0, 1000.0, "", "[]", 1),
            )
            c.execute(
                "INSERT INTO fin_receipts(order_line_id, qty, received_by, ts, packing_slip) VALUES (?, ?, ?, ?, ?)",
                (1, 0, "", "", ""),
            )
            c.execute(
                "INSERT INTO fin_rules(priority, name, match, steps, active, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
                (10, "", "{bad", "[]", 1, ""),
            )
            c.execute("INSERT INTO fin_seq(prefix, n) VALUES (?, ?)", ("PO-", -1))
            c.execute(
                "INSERT INTO fin_suggestions(kind, title, est_amount, need_by, fy, status, dedupe_key) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("", "", -100.0, "", None, "New", "dedupe-580-1"),
            )
            c.execute(
                "INSERT INTO finding_controls(finding_id, standard, control_id, source, who, ts) VALUES (?, ?, ?, ?, ?, ?)",
                (42, "NIST-800-53", "AC-2", "manual", "", ""),
            )
            c.execute(
                "INSERT INTO finding_events(finding_id, ts, who, stage, text) VALUES (?, ?, ?, ?, ?)",
                (None, "", "", "", ""),
            )
            c.execute(
                "INSERT INTO finding_evidence(finding_id, fname, path, size, who, ts) VALUES (?, ?, ?, ?, ?, ?)",
                (42, "ev.txt", "../escape/ev.txt", 0, "", ""),
            )

        endpoints = [
            ("/api/v1/compliance/server-cpe-cache-audit", "server_cpe_cache", "CPE_CACHE_CORRUPT_JSON"),
            ("/api/v1/compliance/server-fin-order-lines-audit", "server_fin_order_lines", "FIN_ORDER_LINE_BAD_QTY"),
            ("/api/v1/compliance/server-fin-policy-audit", "server_fin_policy", "FIN_POLICY_INVERTED_BOUNDS"),
            ("/api/v1/compliance/server-fin-receipts-audit", "server_fin_receipts", "FIN_RECEIPT_BAD_QTY"),
            ("/api/v1/compliance/server-fin-rules-audit", "server_fin_rules", "FIN_RULE_CORRUPT_MATCH"),
            ("/api/v1/compliance/server-fin-seq-audit", "server_fin_seq", "FIN_SEQ_NEGATIVE_COUNTER"),
            ("/api/v1/compliance/server-fin-suggestions-audit", "server_fin_suggestions", "FIN_SUGG_NEG_AMOUNT"),
            ("/api/v1/compliance/server-finding-controls-audit", "server_finding_controls", "FINDING_CTRL_MANUAL_NO_WHO"),
            ("/api/v1/compliance/server-finding-events-audit", "server_finding_events", "FINDING_EVENT_ORPHAN"),
            ("/api/v1/compliance/server-finding-evidence-audit", "server_finding_evidence", "FINDING_EVID_PATH_TRAVERSAL"),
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
        assert rollup["summary"]["pillars_total"] >= 580
        names = {p["key"] for p in rollup["pillars"]}
        for _, pillar, _ in endpoints:
            assert pillar in names
