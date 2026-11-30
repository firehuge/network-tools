import datetime as dt

from test_service import _setup

UTC = dt.timezone.utc


def _never_open():
    # one-off window in the past: deploys must wait (and warn)
    return {"kind": "oneoff", "start": "2020-01-01T00:00:00+00:00", "end": "2020-01-01T01:00:00+00:00"}


def test_window_defers_deploy_and_renew_now_bypasses(svc):
    cid, tid = _setup(svc)
    svc.add_window("past", _never_open())
    svc.set_policy("binding", tid, {"windows": ["past"]})
    rep = svc.run_once()
    assert rep["issued"] and not rep["deployed"] and rep["deferred"][0]["target"] == tid
    plan = svc.schedule_for(svc.db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True))
    assert plan["pending"] and not plan["deploy_now"] and any("no maintenance window" in w for w in plan["warnings"])
    assert svc.renew_now(certs=["web"])["status"] == "confirm-required"
    out = svc.renew_now(certs=["web"], confirm=True, actor="tester")
    assert out["deployed"][0]["status"] == "ok" and not out["errors"]
    acts = [a["action"] for a in svc.db.q("SELECT action FROM audit ORDER BY id")]
    assert "renew_now.start" in acts and "renew_now.done" in acts


def test_policy_precedence_through_db_and_group_rules(svc):
    cid, tid = _setup(svc)
    svc.set_policy("global", None, {"renew_before_days": 10})
    svc.set_policy("device", "sim1", {"renew_before_days": 12})
    svc.add_group("sims", rules={"device_kind": ["simulated"]})
    svc.set_policy("group", "sims", {"renew_before_days": 14})
    t = svc.db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True)
    e, groups = svc.effective_policy(t)
    assert [g["name"] for g in groups] == ["sims"] and e.values["renew_before_days"] == 14 and e.source["renew_before_days"] == "group"
    svc.set_policy("cert", "web", {"renew_before_days": 16})
    assert svc.effective_policy(t)[0].values["renew_before_days"] == 16
    svc.set_policy("binding", tid, {"renew_before_days": 18})
    assert svc.effective_policy(t)[0].source["renew_before_days"] == "binding"


def test_group_conflict_flagged_and_group_renew_now(svc):
    cid, tid = _setup(svc)
    svc.add_group("a"); svc.add_group("b")
    svc.group_add_member("a", cert="web"); svc.group_add_member("b", target=tid)
    svc.set_policy("group", "a", {"renew_before_days": 5}); svc.set_policy("group", "b", {"renew_before_days": 9})
    svc.issue(cid)
    row = svc.schedule_overview()[0]
    assert row["policy"]["renew_before_days"] == 9 and any("group conflict" in w for w in row["warnings"])
    assert svc.renew_now(group="a")["would"]["targets"] == [tid]


def test_exposure_override_and_filters(svc):
    cid, tid = _setup(svc)
    assert svc.schedule_overview()[0]["exposure"] == "internal"
    svc.set_exposure("binding", tid, "external")
    rows = svc.schedule_overview(exposure="external")
    assert rows and rows[0]["exposure_source"] == "binding" and rows[0]["issuer_type"] == "lab-test-ca"
    assert svc.schedule_overview(issuer_type="public-acme") == []
    assert svc.refresh_exposure(resolver=lambda n: ["10.0.0.5"]) == 1
