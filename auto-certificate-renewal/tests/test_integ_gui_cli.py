import json
import re

import pytest
from fastapi.testclient import TestClient

from app import cli, mailer
from app.web import create_app
from tests import integ_pki as P

PW = "Gui-smtp-pass-77x"


@pytest.fixture
def gui(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_device("fw1", "simulated", "fw1")
    svc.add_cert("web", "lab", "web.example.test")
    svc.add_target("web", "fw1", {"type": "service", "name": "s"}, dry_run=False)
    svc.issue(1)
    return app, svc, c


def csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/settings/integrations").text).group(1)


def test_page_renders_and_every_post_needs_csrf(gui):
    app, svc, c = gui
    r = c.get("/settings/integrations")
    assert r.status_code == 200 and "Email (SMTP)" in r.text and "Monitoring API" in r.text and "Central revocation" in r.text and "Get the latest version" in r.text
    for path in ("smtp", "smtp/test", "report/send", "report/schedules", "revocation", "revocation/run", "monitor", "monitor/tokens"):
        assert c.post(f"/settings/integrations/{path}", data={"csrf": "bad"}).status_code == 400, path


def test_smtp_form_saves_without_ever_echoing_the_password(gui):
    app, svc, c = gui
    tok = csrf(c)
    r = c.post("/settings/integrations/smtp", data={"csrf": tok, "host": "smtp.test", "port": "587", "security": "starttls", "username": "u", "password": PW,
                                                    "from_addr": "acr@example.test", "recipients": "a@example.test", "verify_tls": "on"}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/settings/integrations").text
    assert PW not in page and "saved" in page and "smtp.test" in page
    assert PW not in json.dumps(svc.db.q("SELECT * FROM audit"))
    bad = c.post("/settings/integrations/smtp", data={"csrf": tok, "host": "h.test", "security": "none", "username": "u", "password": "x"})
    assert "without TLS" in bad.text and PW not in bad.text
    warn = c.post("/settings/integrations/smtp", data={"csrf": tok, "host": "relay.test", "security": "none", "clear_password": "on", "from_addr": "a@example.test"}, follow_redirects=True)
    assert "Plain SMTP" in warn.text, re.findall(r"class=\"(?:bad|flash)[^<]*<[^<]*", warn.text)[:5]


def test_send_test_email_and_report_actions(gui, monkeypatch):
    app, svc, c = gui
    sent = []
    monkeypatch.setattr(mailer, "SENDER", lambda r, pw, msg, rcpts: sent.append((msg["Subject"], rcpts)))
    tok = csrf(c)
    c.post("/settings/integrations/smtp", data={"csrf": tok, "host": "smtp.test", "port": "587", "security": "starttls", "from_addr": "acr@example.test",
                                                "recipients": "ops@example.test", "verify_tls": "on"})
    assert "Test email sent" in c.post("/settings/integrations/smtp/test", data={"csrf": tok}, follow_redirects=True).text
    assert "Report sent" in c.post("/settings/integrations/report/send", data={"csrf": tok, "within": "60", "fmt_csv": "on"}, follow_redirects=True).text
    assert [s[0] for s in sent][0] == "ACR test email" and "ACR certificate report" in sent[1][0]
    monkeypatch.setattr(mailer, "SENDER", lambda *a: (_ for _ in ()).throw(OSError("relay down")))
    page = c.post("/settings/integrations/smtp/test", data={"csrf": tok}, follow_redirects=True).text
    assert "Test email failed" in page and "relay down" in page          # last status shown in the card
    assert "whole number" in c.post("/settings/integrations/report/send", data={"csrf": tok, "within": "abc"}).text


def test_schedule_add_toggle_delete_through_the_gui(gui):
    app, svc, c = gui
    tok = csrf(c)
    c.post("/settings/integrations/report/schedules", data={"csrf": tok, "name": "weekly", "frequency": "weekly", "weekday": "2", "hour_utc": "7", "within": "30"})
    s = svc.db.q("SELECT * FROM report_schedules", one=True)
    assert s["enabled"] == 0 and s["frequency"] == "weekly" and json.loads(s["filters"]) == {"within": 30}
    c.post(f"/settings/integrations/report/schedules/{s['id']}/enabled", data={"csrf": tok, "enabled": "1"})
    assert svc.db.q("SELECT enabled FROM report_schedules", one=True)["enabled"] == 1
    c.post(f"/settings/integrations/report/schedules/{s['id']}/delete", data={"csrf": tok})
    assert svc.db.q("SELECT count(*) n FROM report_schedules", one=True)["n"] == 0


def test_token_is_displayed_once_then_never(gui):
    app, svc, c = gui
    tok = csrf(c)
    c.post("/settings/integrations/monitor", data={"csrf": tok, "enabled": "on", "allowlist": ""})
    r = c.post("/settings/integrations/monitor/tokens", data={"csrf": tok, "name": "sw", "scope_read_certs": "on", "days": "30"})
    secret = re.search(r"acrm_[0-9a-f]{8}_[A-Za-z0-9_\-]+", r.text).group(0)
    assert "shown only once" in r.text
    again = c.get("/settings/integrations").text
    assert secret not in again and "acrm_" in again                         # only the prefix is listed
    assert TestClient(app).get("/api/v1/monitor/certs", headers={"Authorization": f"Bearer {secret}"}).status_code == 200
    c.post("/settings/integrations/monitor/tokens/1/revoke", data={"csrf": tok})
    assert TestClient(app).get("/api/v1/monitor/certs", headers={"Authorization": f"Bearer {secret}"}).status_code == 401


def test_revocation_settings_and_run_through_the_gui(gui):
    app, svc, c = gui
    tok = csrf(c)
    r = c.post("/settings/integrations/revocation", data={"csrf": tok, "enabled": "on", "interval_hours": "12", "proxy": "http://proxy.test:3128", "alert": "on",
                                                          "override_issuer": "lab", "override_crl": P.CRL_URL}, follow_redirects=True)
    assert "Revocation settings saved" in r.text and "proxy.test" in r.text and P.CRL_URL in r.text
    bad = c.post("/settings/integrations/revocation", data={"csrf": tok, "proxy": "http://u:p@proxy.test:3128"})
    assert "no credentials" in bad.text
    assert "Revocation check finished" in c.post("/settings/integrations/revocation/run", data={"csrf": tok}, follow_redirects=True).text


def test_certificate_page_shows_revocation_badge(gui):
    app, svc, c = gui
    svc.db.ex("""INSERT INTO revocation_status(source,key,cert_id,version_id,subject,serial,status,code,method,reason,revoked_at,detail,checked)
                 VALUES('managed','v1',1,1,'web','1','revoked','revoked','crl','key_compromise','2026-12-01T00:00:00+00:00','listed','2026-12-06T00:00:00+00:00')""")
    page = c.get("/certs/1").text
    assert "Revocation" in page and "revoked" in page and "key_compromise" in page


def test_only_admins_reach_the_settings_page_when_rbac_is_on(gui):
    app, svc, c = gui
    svc.set_setting("rbac", "on", "admin")
    svc.add_user("viewer1", "a-long-password-1", "viewer")
    v = TestClient(app)
    v.post("/login", data={"username": "viewer1", "password": "a-long-password-1"})
    assert v.get("/settings/integrations").status_code == 403
    assert v.post("/settings/integrations/monitor", data={"csrf": "x"}).status_code in (400, 403)


# ------------------------------------------------------------------ CLI
def run_cli(cfg, capsys, monkeypatch, *argv, stdin=None):
    monkeypatch.setenv("ACR_DATA_DIR", str(cfg.data_dir))
    if stdin is not None:
        import io
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    rc = cli.main(list(argv))
    return rc, capsys.readouterr().out


def test_cli_smtp_report_monitor_and_revcheck(cfg, capsys, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "SENDER", lambda r, pw, msg, rcpts: sent.append((msg["Subject"], pw)))
    rc, out = run_cli(cfg, capsys, monkeypatch, "smtp", "set", "--host", "smtp.test", "--from", "acr@example.test", "--to", "ops@example.test", "--username", "u", "--password-stdin", stdin=PW + "\n")
    assert rc == 0 and PW not in out and json.loads(out)["password_set"] is True
    rc, out = run_cli(cfg, capsys, monkeypatch, "smtp", "test")
    assert json.loads(out)["ok"] and sent[0] == ("ACR test email", PW)
    rc, out = run_cli(cfg, capsys, monkeypatch, "smtp", "status")
    assert PW not in out
    rc, out = run_cli(cfg, capsys, monkeypatch, "report", "schedule", "add", "weekly30", "--frequency", "weekly", "--within", "30")
    rc, out = run_cli(cfg, capsys, monkeypatch, "report", "schedule", "list")
    assert json.loads(out)[0]["enabled"] is False                                # off unless --enable
    rc, out = run_cli(cfg, capsys, monkeypatch, "report", "send", "--within", "90")
    assert json.loads(out)["certificates"] == 0
    rc, out = run_cli(cfg, capsys, monkeypatch, "monitor", "api", "status")
    assert json.loads(out)["enabled"] is False
    run_cli(cfg, capsys, monkeypatch, "monitor", "api", "on")
    rc, out = run_cli(cfg, capsys, monkeypatch, "monitor", "token", "create", "ci", "--scope", "read:certs", "--days", "10")
    tok = json.loads(out)["token"]
    rc, out = run_cli(cfg, capsys, monkeypatch, "monitor", "token", "list")
    assert tok not in out and json.loads(out)[0]["name"] == "ci"
    run_cli(cfg, capsys, monkeypatch, "monitor", "token", "revoke", "ci")
    rc, out = run_cli(cfg, capsys, monkeypatch, "revcheck", "set", "--enabled", "on", "--interval-hours", "6", "--auto-renew", "off")
    c = json.loads(out)
    assert c["enabled"] and c["interval_hours"] == 6 and c["auto_renew"] is False
    rc, out = run_cli(cfg, capsys, monkeypatch, "revcheck", "status")
    assert json.loads(out)["config"]["enabled"] is True
    with pytest.raises(SystemExit):
        run_cli(cfg, capsys, monkeypatch, "revcheck", "set", "--interval-hours", "0")
    rc, out = run_cli(cfg, capsys, monkeypatch, "keystore-status")
    assert "smtp_config.password_enc:v3:" in json.loads(out)["secrets"]
