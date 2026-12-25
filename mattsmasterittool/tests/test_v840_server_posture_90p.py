from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "itops.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import importlib
    from app import db
    importlib.reload(db)
    db.init()
    from app.p4 import auto_evidence, cfgcopy, cisattest, segmentation_matrix, topo, grc
    for m in (auto_evidence, cfgcopy, cisattest, segmentation_matrix, topo, grc):
        if hasattr(m, "init"):
            m.init()
    return db, {
        "auto_evidence": auto_evidence,
        "cfgcopy": cfgcopy,
        "cisattest": cisattest,
        "segmentation_matrix": segmentation_matrix,
        "topo": topo,
        "grc": grc,
    }


def test_90_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, mods = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_45d = (now - timedelta(days=45)).isoformat()
    old_20d = (now - timedelta(days=20)).isoformat()
    past_day = (now - timedelta(days=5)).isoformat()

    # Pillar 86 fixtures
    db.ex(
        "INSERT INTO auto_evidence_events(org_id, event_type, source_id, controls_json, title, summary, sha256, evidence_artifact_id, actor, created_at) VALUES (1, 'cis_scan', 'run-1', '[]', 'Scan 1', 'ok', '', NULL, 'svc-ops', ?)",
        (old_45d,),
    )

    # Pillar 87 fixtures
    db.ex(
        "INSERT INTO cfg_destinations(org_id, label, kind, endpoint, bucket, tls_verify, enabled, last_test_ok) VALUES (1, 's3-offsite', 's3', 'https://192.0.2.80', 'cfg-bkt', 0, 1, 0)",
        (),
    )
    db.ex(
        "INSERT INTO cfg_copies(version_id, asset_id, org_id, dest_id, dest_rev, object_key, status, last_error, verified_sha) VALUES (1, 1, 1, 1, 1, 'srv1.cfg', 'failed', 'timeout', '')",
        (),
    )
    db.ex(
        "INSERT INTO cfg_copies(version_id, asset_id, org_id, dest_id, dest_rev, object_key, status, last_error, verified_sha) VALUES (2, 1, 1, 1, 1, 'srv2.cfg', 'done', '', '')",
        (),
    )

    # Pillar 88 fixtures
    db.ex(
        "INSERT INTO cis_attest(asset_id, ctrl_id, status, proposed_by, decided_by, state, evidence_sha, expires, tenant_id) VALUES (1, 'CIS-5.1', 'pass', 'svc-ops', 'svc-ops', 'approved', '', ?, 1)",
        (past_day,),
    )

    # Pillar 89 fixtures
    db.ex(
        "INSERT INTO seg_matrix_policies(org_id, src_zone, dst_zone, action, enabled, updated_at) VALUES (1, 'dmz', 'db', 'forbid', 0, ?)",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO seg_matrix_audits(org_id, policy_count, devices_audited, rules_evaluated, violations_count, verdict, report_sha256, created_by, created_at) VALUES (1, 1, 2, 10, 3, 'fail', '', 'svc-ops', ?)",
        (old_45d,),
    )

    # Pillar 90 fixtures
    db.ex(
        "INSERT INTO topo_src(asset_id, source, ts, data, error) VALUES (1, 'lldp', ?, '{}', 'snmp timeout')",
        (old_20d,),
    )
    db.ex(
        "INSERT INTO topo_links(a_asset, a_port, b_asset, b_name, b_port, proto, seen) VALUES (1, 'eth0', NULL, 'rogue-sw-01', 'gi0/1', 'lldp', ?)",
        (old_20d,),
    )

    app = FastAPI()
    for m in mods.values():
        app.include_router(m.router)

    fake_tok = {"org_id": 1, "scopes": ["compliance:read"], "user": "svc-ops"}
    with patch("app.p4.tenancy.api_auth", return_value=fake_tok):
        client = TestClient(app)

        r86 = client.get("/api/v1/compliance/auto-evidence-freshness-audit")
        assert r86.status_code == 200
        d86 = r86.json()
        assert d86["summary"]["missing_sha256"] == 1
        assert d86["summary"]["unlinked_artifacts"] == 1
        assert d86["summary"]["stale_collection"] is True
        assert client.get("/api/v1/compliance/auto-evidence-freshness-audit?format=md").status_code == 200

        r87 = client.get("/api/v1/compliance/offbox-config-replication-audit")
        assert r87.status_code == 200
        d87 = r87.json()
        assert d87["summary"]["insecure_tls_destinations"] == 1
        assert d87["summary"]["failed_test_destinations"] == 1
        assert d87["summary"]["failed_copies"] == 1
        assert d87["summary"]["unverified_sha_copies"] == 1
        assert client.get("/api/v1/compliance/offbox-config-replication-audit?format=md").status_code == 200

        r88 = client.get("/api/v1/compliance/cis-manual-attestation-audit")
        assert r88.status_code == 200
        d88 = r88.json()
        assert d88["summary"]["expired_attestations"] == 1
        assert d88["summary"]["sod_violations"] == 1
        assert d88["summary"]["missing_evidence_sha"] == 1
        assert client.get("/api/v1/compliance/cis-manual-attestation-audit?format=md").status_code == 200

        r89 = client.get("/api/v1/compliance/workload-segmentation-matrix-audit")
        assert r89.status_code == 200
        d89 = r89.json()
        assert d89["summary"]["disabled_policies"] == 1
        assert d89["summary"]["latest_violations"] == 3
        assert d89["summary"]["stale_audit"] is True
        assert client.get("/api/v1/compliance/workload-segmentation-matrix-audit?format=md").status_code == 200

        r90 = client.get("/api/v1/compliance/infra-topology-integrity-audit")
        assert r90.status_code == 200
        d90 = r90.json()
        assert d90["summary"]["errored_sources"] == 1
        assert d90["summary"]["stale_sources"] == 1
        assert d90["summary"]["unmatched_neighbors"] == 1
        assert client.get("/api/v1/compliance/infra-topology-integrity-audit?format=md").status_code == 200

        dall = mods["grc"].audit_enterprise_server_posture(top_n=10)
        assert dall["summary"]["pillars_total"] == 90
        pillar_ids = {p["key"] for p in dall["pillars"]}
        for key in (
            "auto_evidence_freshness",
            "offbox_config_replication",
            "cis_manual_attestation_hygiene",
            "workload_segmentation_matrix",
            "infra_topology_integrity",
        ):
            assert key in pillar_ids
