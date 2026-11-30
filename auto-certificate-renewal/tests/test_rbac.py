import pytest

from app.rbac import Forbidden, check_pw, hash_pw
from test_service import _setup

PW = "correct horse battery"


def _org(svc):
    cid, tid = _setup(svc)
    svc.add_team("net"); svc.add_team("web")
    svc.set_owner("cert", "web", "net")
    svc.add_user("olga", PW, "operator", ["net"])
    svc.add_user("will", PW, "operator", ["web"])
    svc.add_user("abe", PW, "approver", ["net"])
    svc.add_user("vic", PW, "viewer")
    svc.issue(cid)
    return cid, tid


def test_password_hash():
    h = hash_pw("secret-passphrase", it=1000)
    assert h.startswith("pbkdf2-sha256$1000$") and check_pw("secret-passphrase", h) and not check_pw("nope", h)


def test_single_admin_mode_is_default(svc):
    cid, tid = _org(svc)
    assert not svc.rbac_on() and svc.principal("vic")["role"] == "admin"
    assert svc.authorized_renew_now("vic", targets=[tid], confirm=True)["deployed"][0]["status"] == "ok"


def test_team_ownership_enforced(svc):
    cid, tid = _org(svc)
    svc.set_setting("rbac", "on")
    with pytest.raises(Forbidden):
        svc.authorized_renew_now("will", targets=[tid], confirm=True)
    with pytest.raises(Forbidden):
        svc.authorized_renew_now("vic", targets=[tid], confirm=True)
    assert svc.authorized_renew_now("olga", targets=[tid], confirm=True)["deployed"][0]["status"] == "ok"
    assert svc.authenticate("olga", PW) and not svc.authenticate("olga", "wrong") and svc.principal("admin")["role"] == "admin"
    assert any(a["action"] == "authz.denied" for a in svc.db.q("SELECT action FROM audit"))


def test_approval_flow_two_person_and_override(svc):
    cid, tid = _org(svc)
    svc.set_setting("rbac", "on"); svc.set_setting("approvals", "on")
    v0 = svc.latest_version(cid)["id"]
    r = svc.authorized_renew_now("olga", targets=[tid], confirm=True, reason="cert rotated by vendor")
    assert r["status"] == "pending-approval" and svc.latest_version(cid)["id"] == v0
    with pytest.raises(Forbidden):
        svc.decide(svc.principal("olga"), r["approval"], True)  # operators cannot approve
    svc.set_user("olga", role="approver")
    with pytest.raises(Forbidden, match="two-person"):
        svc.decide(svc.principal("olga"), r["approval"], True)
    out = svc.decide(svc.principal("abe"), r["approval"], True, "ok")
    assert out["status"] == "approved" and out["result"]["deployed"][0]["status"] == "ok" and svc.latest_version(cid)["id"] != v0
    # admin override needs a reason
    r2 = svc.authorized_renew_now("abe", targets=[tid], confirm=True)
    with pytest.raises(ValueError):
        svc.decide(svc.principal("admin"), r2["approval"], True, "", override=True)
    assert svc.decide(svc.principal("admin"), r2["approval"], True, "outage bridge", override=True)["status"] == "overridden"
    acts = [a["action"] for a in svc.db.q("SELECT action FROM audit")]
    assert {"approval.request", "approval.approved", "approval.overridden"} <= set(acts)
