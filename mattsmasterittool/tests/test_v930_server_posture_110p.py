"""Tests for 110-Pillar Enterprise Server Posture Milestone (Pillars 106-110)."""
from __future__ import annotations

import importlib
import time
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit110.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.sessions as sessions
    import app.p4.useradmin as useradmin
    import app.p4.oidc as oidc
    import app.p4.jirapd as jirapd
    import app.p4.netcfg as netcfg
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (sessions, useradmin, oidc, jirapd, netcfg, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (sessions, useradmin, oidc, jirapd, netcfg, grc)


def test_110_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (sessions, useradmin, oidc, jirapd, netcfg, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    past_iso = (now - timedelta(hours=6)).isoformat()
    now_ep = time.time()

    # Pillar 106: sessions
    db.ex("INSERT INTO user_sessions(sid, ref, uid, role, created, last_seen, ip, state) VALUES ('s1', 'r1', 1, 'admin', ?, ?, '192.0.2.10', 'active')", (now_ep - 100000, now_ep - 50000))

    # Pillar 107: useradmin
    db.ex("INSERT INTO pw_reset_tokens(token_hash, user_id, exp, used, created_by, ts) VALUES ('h1', 1, ?, 0, '', ?)", (past_iso, past_iso))

    # Pillar 108: oidc
    db.ex("INSERT INTO oidc_auth_state(state, nonce, code_verifier, redirect_uri, created_at, expires_at, used) VALUES ('st1', 'n1', 'cv1', 'http://192.0.2.20/cb', ?, ?, 0)", (now_ep - 3600, now_ep - 60))
    db.ex("INSERT INTO oidc_mtls_links(user_id, subject_dn, san_upn, updated_at, updated_by) VALUES (1, '', '', ?, 'svc-ops')", (now.isoformat(),))

    # Pillar 109: jirapd
    db.ex("INSERT INTO jp_connections(scope_key, kind, enabled, base_url, secret_enc, routing_key_enc) VALUES ('org1-jira', 'jira', 1, 'http://192.0.2.30', '', '')", ())
    db.ex("INSERT INTO jp_log(ts, conn_id, kind, action, ok, status, message) VALUES (?, 1, 'jira', 'sync', 0, 502, 'bad gateway')", (now.isoformat(),))

    # Pillar 110: netcfg
    db.ex("INSERT INTO cfg_targets(asset_id, vendor, method, host, verify_tls, enabled, last_status) VALUES (1, 'linux', 'https', '192.0.2.40', 0, 1, 'failed')", ())
    db.ex("INSERT INTO cfg_drift(asset_id, version_id, baseline_id, ts, added, removed, status, expected, change_id) VALUES (1, 2, 1, ?, 5, 2, 'Open', 0, NULL)", (now.isoformat(),))

    r106 = sessions.audit_user_session_hygiene(top_n=10)
    assert r106["summary"]["long_lived_sessions"] == 1
    assert r106["summary"]["stale_idle_sessions"] == 1
    assert r106["score"] <= 75

    r107 = useradmin.audit_password_reset_token_hygiene(top_n=10)
    assert r107["summary"]["expired_unused_tokens"] == 1
    assert r107["summary"]["unattributed_tokens"] == 1
    assert r107["score"] <= 65

    r108 = oidc.audit_oidc_mtls_binding_hygiene(top_n=10)
    assert r108["summary"]["insecure_redirect_uris"] == 1
    assert r108["summary"]["incomplete_mtls_links"] == 1
    assert r108["summary"]["expired_unused_states"] == 1
    assert r108["score"] <= 50

    r109 = jirapd.audit_itsm_jira_pd_sync(top_n=10)
    assert r109["summary"]["insecure_http_connections"] == 1
    assert r109["summary"]["missing_credential_connections"] == 1
    assert r109["summary"]["failed_sync_events"] == 1
    assert r109["score"] <= 50

    r110 = netcfg.audit_infra_config_drift(top_n=10)
    assert r110["summary"]["tls_verify_disabled_targets"] == 1
    assert r110["summary"]["failed_pull_targets"] == 1
    assert r110["summary"]["open_unapproved_drifts"] == 1
    assert r110["score"] <= 60

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 110
    for k in (
        "user_session_hygiene",
        "password_reset_token_hygiene",
        "oidc_mtls_binding_hygiene",
        "itsm_jira_pd_sync",
        "infra_config_drift",
    ):
        assert k in keys
