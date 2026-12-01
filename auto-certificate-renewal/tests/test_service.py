import datetime as dt
import json

from app.adapters import simulated
from app.issuers.base import renew_at_default


def _setup(svc, binding=None, dev_settings=None):
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test", ["web.example.test", "www.example.test"])
    svc.add_device("sim1", "simulated", "sim1", settings=dev_settings or {})
    tid = svc.add_target("web", "sim1", binding or {"type": "service", "name": "https"}, dry_run=False)
    return cid, tid


def test_issue_deploy_rotate_cleanup(svc):
    cid, tid = _setup(svc)
    assert svc.due()[0][1] == "never issued"
    v1 = svc.issue(cid)
    r = svc.deploy(tid)
    assert r["status"] == "ok", r
    st = simulated.STORES["sim1"]
    assert st["bound"]["https"] == r["object"] and st["commits"] == 1
    # renewals: new names, previous kept for rollback, older removed
    names = [r["object"]]
    for minute in (1, 2):
        svc.db.ex("UPDATE cert_versions SET issued=? WHERE id=(SELECT MAX(id) FROM cert_versions)",
                  ((dt.datetime(2026, 12, 1, 0, minute, tzinfo=dt.timezone.utc)).isoformat(),))
        svc.issue(cid)
        r = svc.deploy(tid)
        assert r["status"] == "ok", r
        names.append(r["object"])
    t = svc.db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True)
    assert len(json.loads(t["objects"])) == 2 and len(st["objects"]) == 2
    assert st["bound"]["https"] == t["deployed_object"]
    inv = svc.inventory("sim1")
    assert sum(1 for x in inv if x["used_by"] == ["https"]) == 1 and all(x["managed_by_acr"] for x in inv)
    assert v1


def test_dry_run_changes_nothing(svc):
    cid, tid = _setup(svc)
    svc.issue(cid)
    r = svc.deploy(tid, dry_run=True)
    assert r["status"] == "dry-run" and any(s.split(" ", 1)[1].startswith("PLAN") for s in r["steps"])
    assert simulated.STORES.get("sim1", {"objects": {}})["objects"] == {}


def test_global_safe_mode_forces_dry_run(svc):
    cid, tid = _setup(svc)
    svc.issue(cid)
    svc.cfg.dry_run_only = True
    assert svc.deploy(tid, dry_run=False)["status"] == "dry-run"


def test_verify_failure_rolls_back(svc):
    cid, tid = _setup(svc)
    svc.issue(cid)
    ok = svc.deploy(tid)
    good = ok["object"]
    svc.db.ex("UPDATE devices SET settings=? WHERE name='sim1'", (json.dumps({"fail": "verify"}),))
    svc.db.ex("UPDATE cert_versions SET issued='2026-12-01T00:05:00+00:00' WHERE id=1")
    svc.issue(cid)
    r = svc.deploy(tid)
    assert r["status"] == "failed" and r["rolled_back"]
    st = simulated.STORES["sim1"]
    assert st["bound"]["https"] == good and list(st["objects"]) == [good]
    assert svc.db.q("SELECT action FROM audit ORDER BY id DESC LIMIT 1", one=True)["action"] == "deploy.failed"


def test_preflight_failure_touches_nothing(svc):
    cid, tid = _setup(svc, dev_settings={"fail": "preflight"})
    svc.issue(cid)
    r = svc.deploy(tid)
    assert r["status"] == "failed" and simulated.STORES.get("sim1", {"objects": {}})["objects"] == {}


def test_run_once_issues_and_deploys(svc):
    _setup(svc)
    rep = svc.run_once()
    assert rep["issued"] and rep["deployed"][0]["status"] == "ok" and not rep["errors"]
    assert svc.run_once() == {"issued": [], "deployed": [], "errors": []}


def test_renew_at_two_thirds(svc):
    cid, _ = _setup(svc)
    svc.issue(cid)
    v = svc.latest_version(cid)
    nb, na = dt.datetime.fromisoformat(v["not_before"]), dt.datetime.fromisoformat(v["not_after"])
    assert abs((dt.datetime.fromisoformat(v["renew_at"]) - (nb + (na - nb) * 2 / 3)).total_seconds()) < 2
    assert renew_at_default(v["cert_pem"].encode(), 20) < dt.datetime.fromisoformat(v["renew_at"])


def test_secrets_are_encrypted_at_rest(svc, cfg):
    svc.add_device("d", "simulated", "d", creds={"password": "s3cret-value"})
    raw = open(cfg.db_path, "rb").read()
    assert b"s3cret-value" not in raw


def test_cleanup_after_rollback_keeps_the_rollback_target(svc):
    """deploy v1, renew v2, roll back to v1, renew v3: cleanup must delete v2, not v1 (v1 is what rollback rebinds)."""
    cid, tid = _setup(svc)
    names = []
    for minute in (0, 1):
        if minute:
            svc.db.ex("UPDATE cert_versions SET issued=? WHERE id=(SELECT MAX(id) FROM cert_versions)",
                      ((dt.datetime(2026, 12, 1, 0, minute, tzinfo=dt.timezone.utc)).isoformat(),))
        svc.issue(cid)
        names.append(svc.deploy(tid)["object"])
    svc.rollback_target(tid)
    st = simulated.STORES["sim1"]
    assert st["bound"]["https"] == names[0]
    svc.db.ex("UPDATE cert_versions SET issued=? WHERE id=(SELECT MAX(id) FROM cert_versions)",
              ((dt.datetime(2026, 12, 1, 0, 2, tzinfo=dt.timezone.utc)).isoformat(),))
    svc.issue(cid)
    v3 = svc.deploy(tid)["object"]
    assert names[0] in st["objects"] and names[1] not in st["objects"] and v3 in st["objects"]
    r = svc.rollback_target(tid)
    assert r["status"] == "rolled back" and st["bound"]["https"] == names[0]
