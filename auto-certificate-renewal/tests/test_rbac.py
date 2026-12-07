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


def _acts(svc):
    return [a["action"] for a in svc.db.q("SELECT action FROM audit")]


def test_set_reset_delete_user_and_audit(svc):
    svc.add_team("net")
    svc.add_user("olga", PW, "operator", ["net"])
    svc.set_user("olga", role="approver", teams=["net"], actor="admin")
    u = svc.get_user("olga")
    assert u["role"] == "approver" and u["teams"] == ["net"]
    with pytest.raises(ValueError, match="unknown team"):
        svc.set_user("olga", teams=["nope"])
    svc.reset_password("olga", "new-pass-word-1", actor="admin")
    assert svc.authenticate("olga", "new-pass-word-1") and not svc.authenticate("olga", PW)
    with pytest.raises(ValueError, match="12"):
        svc.reset_password("olga", "short")
    svc.set_user("olga", disabled=True, actor="admin")
    assert svc.get_user("olga")["disabled"] and not svc.authenticate("olga", "new-pass-word-1")
    svc.set_user("olga", disabled=False, actor="admin")
    assert svc.authenticate("olga", "new-pass-word-1")
    svc.delete_user("olga", actor="admin")
    assert svc.get_user("olga") is None
    acts = _acts(svc)
    assert {"user.add", "user.update", "user.password_reset", "user.delete"} <= set(acts)
    # no leftover set_user name; passwords never appear in the audit log
    blob = " ".join(r["detail"] for r in svc.db.q("SELECT detail FROM audit"))
    assert PW not in blob and "new-pass-word-1" not in blob
    with pytest.raises(ValueError, match="no user"):
        svc.delete_user("olga")


def test_last_admin_guard(svc, tmp_path):
    svc.add_user("rooty", PW, "admin")
    svc.set_setting("rbac", "on")
    assert not svc.bootstrap_admin_available()
    with pytest.raises(ValueError, match="last enabled admin"):
        svc.set_user("rooty", role="viewer")
    with pytest.raises(ValueError, match="last enabled admin"):
        svc.set_user("rooty", disabled=True)
    with pytest.raises(ValueError, match="last enabled admin"):
        svc.delete_user("rooty")
    # a second admin, or turning RBAC off, lifts the guard
    svc.add_user("other", PW, "admin")
    svc.delete_user("other")
    svc.set_setting("rbac", "off")
    svc.set_user("rooty", role="viewer")
    assert svc.get_user("rooty")["role"] == "viewer"
    svc.set_user("rooty", role="admin")
    # with the built-in login available, the last DB admin may be removed
    (tmp_path / "initial_admin_password").write_text("bootstrap-pass-1\n")
    svc.set_setting("rbac", "on")
    assert svc.bootstrap_admin_available()
    svc.delete_user("rooty")
    assert svc.get_user("rooty") is None


def test_change_password(svc):
    svc.add_user("olga", PW, "operator")
    with pytest.raises(ValueError, match="current password"):
        svc.change_password("olga", "wrong-password", "new-pass-word-1")
    with pytest.raises(ValueError, match="12"):
        svc.change_password("olga", PW, "short")
    svc.change_password("olga", PW, "new-pass-word-1", actor="olga")
    assert svc.authenticate("olga", "new-pass-word-1") and not svc.authenticate("olga", PW)
    assert "user.password_change" in _acts(svc)
    with pytest.raises(ValueError, match="no password"):
        svc.change_password("nobody", PW, "new-pass-word-1")


def test_cli_passwd_and_delete_user(svc, cfg, capsys, monkeypatch):
    import io
    from app import cli
    svc.add_user("olga", PW, "operator")
    monkeypatch.setattr("sys.stdin", io.StringIO("cli-new-pass-1\n"))
    cli.main(["passwd", "olga"])
    assert svc.authenticate("olga", "cli-new-pass-1")
    capsys.readouterr()
    assert cli.main(["delete-user", "olga"]) == 0
    assert "Not run" in capsys.readouterr().out and svc.get_user("olga")
    cli.main(["delete-user", "olga", "--yes"])
    assert svc.get_user("olga") is None
