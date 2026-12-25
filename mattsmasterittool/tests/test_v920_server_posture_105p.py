"""Tests for 105-Pillar Enterprise Server Posture Milestone (Pillars 101-105)."""
from __future__ import annotations

import importlib
import time
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit105.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.profiles as profiles
    import app.p4.problems as problems
    import app.p4.oncall as oncall
    import app.p4.repsched as repsched
    import app.p4.webauthn as webauthn
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (profiles, problems, oncall, repsched, webauthn, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (profiles, problems, oncall, repsched, webauthn, grc)


def test_105_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (profiles, problems, oncall, repsched, webauthn, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_20d = (now - timedelta(days=20)).isoformat()
    old_120d = (now - timedelta(days=120)).isoformat()
    past_5d = (now - timedelta(days=5)).isoformat()

    # Pillar 101: profiles
    db.ex("INSERT INTO profile_drift_run(scope_kind, scope_id, ts, who, profile_id) VALUES ('org', 1, ?, 'svc-ops', 'cis-l2')", (old_20d,))
    db.ex("INSERT INTO profile_drift(run_id, setting_key, expected, actual, status) VALUES (1, 'sshd.permit_root', 'no', 'yes', 'drift')", ())
    db.ex("INSERT INTO profile_deviation(scope_kind, scope_id, setting_key, justification, expires, state, created_by, decided_by) VALUES ('org', 1, 'tls.min', 'legacy', ?, 'approved', 'svc-ops', 'svc-ops')", (past_5d,))

    # Pillar 102: problems
    db.ex("INSERT INTO problems(problem_key, title, status, priority, owner, root_cause) VALUES ('PRB-1', 'DB Latency', 'Open', 'P1', '', '')", ())
    db.ex("INSERT INTO problem_actions(problem_id, title, owner, due, done) VALUES (1, 'Tune indexes', 'svc-ops', ?, 0)", (past_5d,))

    # Pillar 103: oncall
    db.ex("INSERT INTO oncall_schedules(name, members) VALUES ('Primary Linux', 'svc-ops')", ())
    db.ex("INSERT INTO esc_policies(name, steps) VALUES ('Core Infra', '[]')", ())
    db.ex("INSERT INTO pages(ts, title, severity, status) VALUES (?, 'Host down', 'critical', 'Triggered')", (now.isoformat(),))

    # Pillar 104: repsched
    db.ex("INSERT INTO rs_schedules(name, owner, report_key, fmt, freq, cron, tz) VALUES ('Weekly CIS', '', 'cis_summary', 'pdf', 'weekly', '0 8 * * 1', 'UTC')", ())
    db.ex("INSERT INTO rs_runs(sched_id, sched_name, status, sha256, archived, error) VALUES (1, 'Weekly CIS', 'failed', '', 1, 'smtp timeout')", ())

    # Pillar 105: webauthn
    db.ex("INSERT INTO webauthn_credentials(user_id, cred_id, pubkey_pem, alg, label, created_at, last_used_at) VALUES (1, 'cred-1', 'PEM', -7, 'YubiKey 1', ?, ?)", (old_120d, old_120d))
    db.ex("INSERT INTO webauthn_challenges(challenge, purpose, user_id, expires_at, created_at) VALUES ('ch-1', 'login', 1, ?, ?)", (time.time() - 600, now.isoformat()))

    r101 = profiles.audit_hardening_profile_drift(top_n=10)
    assert r101["summary"]["open_drifts"] == 1
    assert r101["summary"]["expired_deviations"] == 1
    assert r101["summary"]["sod_violations"] == 1
    assert r101["summary"]["stale_drift_run"] is True
    assert r101["score"] <= 50

    r102 = problems.audit_problem_rca_hygiene(top_n=10)
    assert r102["summary"]["high_priority_missing_rca"] == 1
    assert r102["summary"]["unowned_problems"] == 1
    assert r102["summary"]["overdue_actions"] == 1
    assert r102["score"] <= 60

    r103 = oncall.audit_oncall_escalation_readiness(top_n=10)
    assert r103["summary"]["thin_schedules"] == 1
    assert r103["summary"]["empty_escalation_policies"] == 1
    assert r103["summary"]["unacknowledged_pages"] == 1
    assert r103["score"] <= 50

    r104 = repsched.audit_scheduled_report_delivery(top_n=10)
    assert r104["summary"]["ownerless_schedules"] == 1
    assert r104["summary"]["failed_runs"] == 1
    assert r104["summary"]["archived_missing_sha256"] == 1
    assert r104["score"] <= 60

    r105 = webauthn.audit_webauthn_fido2_hygiene(top_n=10)
    assert r105["summary"]["stale_credentials"] == 1
    assert r105["summary"]["expired_challenges"] == 1
    assert r105["summary"]["single_key_users"] == 1
    assert r105["score"] <= 70

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) >= 105
    for k in (
        "hardening_profile_drift",
        "problem_rca_hygiene",
        "oncall_escalation_readiness",
        "scheduled_report_delivery",
        "webauthn_fido2_hygiene",
    ):
        assert k in keys
