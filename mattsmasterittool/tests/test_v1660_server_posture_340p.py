"""v16.6.0-beta.1: 340-Pillar Enterprise Server Posture Milestone (Pillars 331-340)."""
import os
import time
os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.p4 import tenancy


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_340p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_331_340 = [
    "/api/v1/compliance/server-certauto-profile-cred-and-settings-audit",
    "/api/v1/compliance/server-certauto-push-failure-and-sha256-audit",
    "/api/v1/compliance/server-certauto-run-verdict-and-change-link-audit",
    "/api/v1/compliance/server-certauto-signed-chain-and-sha256-audit",
    "/api/v1/compliance/server-container-checkin-findings-and-env-scrub-audit",
    "/api/v1/compliance/server-container-workload-priv-root-and-digest-audit",
    "/api/v1/compliance/server-falcon-edr-host-containment-and-vulns-audit",
    "/api/v1/compliance/server-device-cred-tls-sha1-and-test-health-audit",
    "/api/v1/compliance/server-inbound-webhook-replay-burst-audit",
    "/api/v1/compliance/server-ipam-dns-audit-drift-and-ptr-mismatch-audit",
]


def test_enterprise_server_posture_340_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 340
    for route in ROUTES_331_340:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_331_certauto_profile(client):
    _, db = client
    db.ex("INSERT INTO certauto_profiles(org_id, name, kind, settings, cred_id, created_by, ts) VALUES (1, 'ca-p1', 'acme', '{}', NULL, '', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_certauto_profile_cred_and_settings_audit
    codes = {f["code"] for f in audit_server_certauto_profile_cred_and_settings_audit()["findings"]}
    assert "CERTAUTO_PROFILE_MISSING_CRED" in codes
    assert "CERTAUTO_PROFILE_EMPTY_SETTINGS" in codes


def test_pillar_332_certauto_push(client):
    _, db = client
    db.ex("INSERT INTO certauto_pushes(org_id, asset_id, cert_id, change_id, kind, object_name, sha256, status, who, ts, rolled_back_ts) VALUES (1, 1, 1, NULL, 'tls', 'web-cert', 'short', 'failed', 'svc-ops', '2026-01-01T00:00:00Z', '2026-01-01T01:00:00Z')")
    from app.p4.grc import audit_server_certauto_push_failure_and_sha256_audit
    codes = {f["code"] for f in audit_server_certauto_push_failure_and_sha256_audit()["findings"]}
    assert "CERTAUTO_PUSH_FAILED" in codes
    assert "CERTAUTO_PUSH_MISSING_SHA256" in codes
    assert "CERTAUTO_PUSH_UNLINKED_CHANGE" in codes


def test_pillar_333_certauto_run(client):
    _, db = client
    db.ex("INSERT INTO certauto_runs(org_id, asset_id, kind, host, port, verdict, change_id, status, who, ts) VALUES (1, 1, 'tls', '192.0.2.20', 443, 'fail', NULL, 'failed', 'svc-ops', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_certauto_run_verdict_and_change_link_audit
    codes = {f["code"] for f in audit_server_certauto_run_verdict_and_change_link_audit()["findings"]}
    assert "CERTAUTO_RUN_FAILED" in codes
    assert "CERTAUTO_RUN_NO_CHANGE_ID" in codes


def test_pillar_334_certauto_signed(client):
    _, db = client
    db.ex("INSERT INTO certauto_signed(cert_id, org_id, profile_id, method, chain_pem, sha256, who, ts) VALUES (10, 1, 1, 'acme', 'invalid', 'short', '', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_certauto_signed_chain_and_sha256_audit
    codes = {f["code"] for f in audit_server_certauto_signed_chain_and_sha256_audit()["findings"]}
    assert "CERTAUTO_SIGNED_MISSING_CHAIN" in codes
    assert "CERTAUTO_SIGNED_BAD_SHA256" in codes


def test_pillar_335_container_checkin(client):
    _, db = client
    db.ex("INSERT INTO container_checkins(tenant_id, cluster_name, runtime, workloads_count, findings_count, scrubbed_env_count, remote_ip, ts) VALUES (1, 'prod-k8s', 'containerd', 12, 15, 2, '192.0.2.30', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_container_checkin_findings_and_env_scrub_audit
    codes = {f["code"] for f in audit_server_container_checkin_findings_and_env_scrub_audit()["findings"]}
    assert "CONTAINER_CHECKIN_HIGH_FINDINGS" in codes
    assert "CONTAINER_CHECKIN_SECRET_ENV_DETECTED" in codes


def test_pillar_336_container_workload(client):
    _, db = client
    db.ex("INSERT INTO container_workloads(tenant_id, cluster_name, namespace, pod_name, container_name, image, image_digest, network_mode, privileged, run_as_root, last_seen, updated_at) VALUES (1, 'prod-k8s', 'default', 'api-0', 'api', 'nginx:latest', '', 'host', 1, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_container_workload_priv_root_and_digest_audit
    codes = {f["code"] for f in audit_server_container_workload_priv_root_and_digest_audit()["findings"]}
    assert "CONTAINER_WORKLOAD_PRIVILEGED" in codes
    assert "CONTAINER_WORKLOAD_RUN_AS_ROOT" in codes
    assert "CONTAINER_WORKLOAD_HOST_NETWORK" in codes
    assert "CONTAINER_WORKLOAD_UNPINNED_DIGEST" in codes


def test_pillar_337_falcon_edr(client):
    _, db = client
    db.ex("INSERT INTO falcon_hosts(org_id, device_id, hostname, sensor_version, containment_status, spotlight_vulns, synced_at) VALUES (1, 'dev-1', 'srv-01', '', 'contained', 14, '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_falcon_edr_host_containment_and_vulns_audit
    codes = {f["code"] for f in audit_server_falcon_edr_host_containment_and_vulns_audit()["findings"]}
    assert "FALCON_HOST_CONTAINED" in codes
    assert "FALCON_HOST_HIGH_SPOTLIGHT_VULNS" in codes
    assert "FALCON_HOST_MISSING_SENSOR_VERSION" in codes


def test_pillar_338_device_cred(client):
    _, db = client
    db.ex("INSERT INTO device_creds(asset_id, method, vendor, host, port, verify_tls, enabled, last_ok, legacy_sha1_kex) VALUES (1, 'ssh', 'linux', '198.51.100.12', 22, 0, 1, 0, 1)")
    from app.p4.grc import audit_server_device_cred_tls_sha1_and_test_health_audit
    codes = {f["code"] for f in audit_server_device_cred_tls_sha1_and_test_health_audit()["findings"]}
    assert "DEVICE_CRED_TLS_VERIFY_DISABLED" in codes
    assert "DEVICE_CRED_LEGACY_SHA1_KEX" in codes
    assert "DEVICE_CRED_LAST_TEST_FAILED" in codes


def test_pillar_339_inbound_webhook_replay(client):
    _, db = client
    now = time.time()
    for i in range(11):
        db.ex("INSERT INTO inbound_webhook_replays(org_id, sig_hash, idem_key, ts) VALUES (1, ?, '', ?)", (f"sig-{i}", now))
    from app.p4.grc import audit_server_inbound_webhook_replay_burst_audit
    codes = {f["code"] for f in audit_server_inbound_webhook_replay_burst_audit()["findings"]}
    assert "WEBHOOK_REPLAY_BURST_24H" in codes
    assert "WEBHOOK_REPLAY_MISSING_IDEM_KEY" in codes


def test_pillar_340_ipam_dns_audit(client):
    _, db = client
    db.ex("INSERT INTO ipam_dns_audit(ip_id, fqdn, a_result, ptr_result, status, checked) VALUES (1, 'app01.example.invalid', 'mismatch', 'missing', 'mismatch', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_ipam_dns_audit_drift_and_ptr_mismatch_audit
    codes = {f["code"] for f in audit_server_ipam_dns_audit_drift_and_ptr_mismatch_audit()["findings"]}
    assert "IPAM_DNS_AUDIT_DRIFT" in codes
