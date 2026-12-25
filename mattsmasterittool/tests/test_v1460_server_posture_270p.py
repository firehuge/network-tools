"""Unit tests for v14.6.0 270-Pillar Enterprise Server Posture Milestone (Pillars 266-270)."""
import datetime as _dt
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_270p.db"
    monkeypatch.setenv("ITOPS_DB", str(db_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    from app import db
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    from app.p4 import MODULES
    for m in MODULES:
        if hasattr(m, "init"):
            try:
                m.init()
            except Exception:
                pass
    from app.main import app
    from app.p4 import tenancy
    monkeypatch.setattr(
        tenancy,
        "api_auth",
        lambda req, scope=None: {"user": "svc-ops", "role": "admin", "scopes": ["*"]},
    )
    return TestClient(app), db


def test_pillar_266_audit_bundle_signing_and_anchor_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_audit_bundle_signing_and_anchor_audit

    clean = audit_server_audit_bundle_signing_and_anchor_audit()
    assert clean["pillar"] == "server_audit_bundle_signing_and_anchor_audit"
    assert clean["status"] == "pass"

    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    db.ex(
        "INSERT INTO audit_bundle_runs (org_id, bundle_id, filename, bundle_sha256, manifest_sha256, signed, signer_fingerprint, created_at) "
        "VALUES (1, 'bnd-266', 'audit-266.zip', '', '', 0, '', ?)",
        (now_iso,),
    )
    db.ex(
        "INSERT INTO audit_anchors (ts, last_id, head_hash, sig, alg) "
        "VALUES ('2025-01-01T00:00:00Z', 10, '', '', 'ed25519')"
    )
    dirty = audit_server_audit_bundle_signing_and_anchor_audit()
    assert dirty["summary"]["unsigned_bundles"] == 1
    assert dirty["summary"]["unsigned_anchors"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_267_vendor_attestation_expiry_and_risk_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_vendor_attestation_expiry_and_risk_audit

    clean = audit_server_vendor_attestation_expiry_and_risk_audit()
    assert clean["pillar"] == "server_vendor_attestation_expiry_and_risk_audit"
    assert clean["status"] == "pass"

    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    db.ex(
        "INSERT INTO vendor_attestations (org_id, vendor_id, attestation_type, issuer, expires_date, sha256, created_at) "
        "VALUES (1, 10, 'soc2_type2', 'CPA Firm', '2025-01-01', '', ?)",
        (now_iso,),
    )
    db.ex(
        "INSERT INTO vendor_risk_profiles (org_id, vendor_name, criticality, review_cadence_days, last_reviewed_at, status, created_at, updated_at) "
        "VALUES (1, 'Example Cloud Vendor', 'critical', 365, '2023-01-01', 'active', ?, ?)",
        (now_iso, now_iso),
    )
    dirty = audit_server_vendor_attestation_expiry_and_risk_audit()
    assert dirty["summary"]["expired_attestations"] == 1
    assert dirty["summary"]["overdue_critical_vendors"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_268_webauthn_passkey_hygiene_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_webauthn_passkey_hygiene_and_revocation_audit

    clean = audit_server_webauthn_passkey_hygiene_and_revocation_audit()
    assert clean["pillar"] == "server_webauthn_passkey_hygiene_and_revocation_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO webauthn_credentials (user_id, cred_id, pubkey_pem, alg, sign_count, label, created_at, last_used_at, revoked_at) "
        "VALUES (1, 'cred-268', 'synthetic-pubkey-ref', -7, 0, 'Desk Key', '2024-01-01T00:00:00Z', '2025-01-01T00:00:00Z', NULL)"
    )
    dirty = audit_server_webauthn_passkey_hygiene_and_revocation_audit()
    assert dirty["summary"]["stale_keys"] == 1
    assert dirty["summary"]["findings_count"] >= 2
    assert dirty["status"] in ("warn", "fail")


def test_pillar_269_agent_script_host_and_nic_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_agent_script_host_allow_custom_and_nic_audit

    clean = audit_server_agent_script_host_allow_custom_and_nic_audit()
    assert clean["pillar"] == "server_agent_script_host_allow_custom_and_nic_audit"
    assert clean["status"] == "pass"

    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    db.ex(
        "INSERT INTO agent_script_hosts (org_id, asset_id, enabled, allow_custom, max_timeout_sec, updated_by, updated_ts) "
        "VALUES (1, 269, 1, 1, 900, 'svc-ops', ?)",
        (now_iso,),
    )
    db.ex(
        "INSERT INTO agent_nics (org_id, asset_id, iface, mac, state, mtu, collected_ts) "
        "VALUES (1, 269, 'eth1', '00:00:5e:00:53:01', 'down', 1500, ?)",
        (now_iso,),
    )
    dirty = audit_server_agent_script_host_allow_custom_and_nic_audit()
    assert dirty["summary"]["custom_script_hosts"] == 1
    assert dirty["summary"]["down_nics"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_270_ai_eval_golden_citation_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_ai_eval_golden_citation_and_regression_audit

    clean = audit_server_ai_eval_golden_citation_and_regression_audit()
    assert clean["pillar"] == "server_ai_eval_golden_citation_and_regression_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO ai_golden_runs (family, ts, model, cases, agree, citation_fail, pass, who) "
        "VALUES ('grc-evidence', '2026-12-25T08:00:00Z', 'eval-model-v1', 20, 12, 3, 0, 'svc-ops')"
    )
    dirty = audit_server_ai_eval_golden_citation_and_regression_audit()
    assert dirty["summary"]["failed_suites"] == 1
    assert dirty["summary"]["citation_failures"] == 3
    assert dirty["status"] in ("warn", "fail")


def test_enterprise_server_posture_270_pillars_and_endpoints(tmp_path, monkeypatch):
    client, _ = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_enterprise_server_posture

    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 270
    names = {p["key"] for p in report["pillars"]}
    for expected in (
        "server_audit_bundle_signing_and_anchor_audit",
        "server_vendor_attestation_expiry_and_risk_audit",
        "server_webauthn_passkey_hygiene_and_revocation_audit",
        "server_agent_script_host_allow_custom_and_nic_audit",
        "server_ai_eval_golden_citation_and_regression_audit",
    ):
        assert expected in names

    for ep in (
        "/api/v1/compliance/server-audit-bundle-signing-and-anchor-audit",
        "/api/v1/compliance/server-vendor-attestation-expiry-and-risk-audit",
        "/api/v1/compliance/server-webauthn-passkey-hygiene-and-revocation-audit",
        "/api/v1/compliance/server-agent-script-host-allow-custom-and-nic-audit",
        "/api/v1/compliance/server-ai-eval-golden-citation-and-regression-audit",
    ):
        r_json = client.get(ep)
        assert r_json.status_code == 200
        assert "findings" in r_json.json()
        r_md = client.get(f"{ep}?format=md")
        assert r_md.status_code == 200
        assert "#" in r_md.text
