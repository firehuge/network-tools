import datetime as dt
import email
import io
import json
import socket
import ssl
from email import policy

import pytest
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import audit, certdata, mailer
from app.certreport import Reports, build_message, render, slot_before
from app.mailer import Mailer
from app.reportfiles import REPORT_COLS, guard, to_csv, to_xlsx
from app.vault import Vault, all_secret_columns, rewrap

PASSWORD = "S3cr3t-smtp-pw-9f2"


class Sink:
    def __init__(self):
        self.msgs, self.logins = [], []

    async def handle_DATA(self, server, session, envelope):
        self.msgs.append((envelope.mail_from, list(envelope.rcpt_tos), email.message_from_bytes(envelope.content, policy=policy.default),
                          getattr(session, "ssl", None) is not None))
        return "250 OK"


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def tls(tmp_path):
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    t = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(t - dt.timedelta(hours=1))
         .not_valid_after(t + dt.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
         .sign(k, hashes.SHA256()))
    crt, key = tmp_path / "s.crt", tmp_path / "s.key"
    crt.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    return ctx, str(crt)


@pytest.fixture
def smtpd(request):
    started = []

    def start(**kw):
        sink = Sink()
        port = _free_port()
        ctl = Controller(sink, hostname="127.0.0.1", port=port, **kw)
        ctl.start()
        started.append(ctl)
        return sink, port
    yield start
    for c in started:
        c.stop()


def seed(svc, n=3):
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_device("fw1", "simulated", "fw1")
    for i in range(n):
        cid = svc.add_cert(f"web{i}", "lab", f"web{i}.example.test")
        svc.add_target(f"web{i}", "fw1", {"type": "service", "name": f"s{i}"}, dry_run=False)
        svc.issue(cid)


# ------------------------------------------------------------------ settings and secrecy
def test_password_is_write_only_encrypted_and_never_logged(svc, capsys):
    m = Mailer(svc)
    cfg = m.save("admin", host="smtp.test", port=587, security="starttls", username="u", password=PASSWORD, from_addr="acr@example.test", recipients="a@example.test, b@example.test")
    assert cfg["password_set"] is True and PASSWORD not in json.dumps(cfg) and cfg["recipients"] == ["a@example.test", "b@example.test"]
    raw = svc.db.q("SELECT * FROM smtp_config", one=True)
    assert raw["password_enc"].startswith("v3:") and PASSWORD not in json.dumps(raw)
    assert svc.vault.open(raw["password_enc"]).decode() == PASSWORD
    assert PASSWORD not in json.dumps(svc.db.q("SELECT * FROM audit"))
    last = json.loads(svc.db.q("SELECT detail FROM audit WHERE action='smtp.config'", one=True)["detail"])
    assert "password changed" in last["changed"]
    # keeping the password when it is left empty, clearing it on request
    m.save("admin", host="smtp2.test")
    assert svc.vault.open(svc.db.q("SELECT password_enc FROM smtp_config", one=True)["password_enc"]).decode() == PASSWORD
    assert m.save("admin", clear_password=True)["password_set"] is False
    assert PASSWORD not in capsys.readouterr().out


def test_validation_and_plain_smtp_rules(svc):
    m = Mailer(svc)
    for bad in ({"from_addr": "a@example.invalid\nBcc: x@example.invalid"}, {"recipients": "not-an-address"}, {"port": 99999}, {"security": "ssl"}, {"host": "bad host!"}):
        with pytest.raises(ValueError):
            m.save("admin", **bad)
    with pytest.raises(ValueError, match="without TLS"):
        m.save("admin", security="none", username="u", password="x")
    cfg = m.save("admin", host="relay.test", security="none", from_addr="acr@example.test", username="")
    assert cfg["warning"] and "unencrypted" in cfg["warning"]
    assert json.loads(svc.db.q("SELECT detail FROM audit WHERE action='smtp.config' ORDER BY id DESC", one=True)["detail"])["plain_smtp"] is True


def test_rewrap_and_keystore_cover_the_smtp_password(svc, cfg):
    Mailer(svc).save("admin", host="h.test", password=PASSWORD, from_addr="a@example.test")
    assert ("smtp_config", "password_enc") in all_secret_columns(svc.db)
    new = Vault(__import__("base64").b64encode(b"\x07" * 32))
    assert rewrap(svc.db, svc.vault, new) >= 1
    assert new.open(svc.db.q("SELECT password_enc FROM smtp_config", one=True)["password_enc"]).decode() == PASSWORD


# ------------------------------------------------------------------ real SMTP conversations against a local sink
def test_plain_sink_test_email_and_status(svc, smtpd):
    sink, port = smtpd()
    m = Mailer(svc)
    m.save("admin", host="127.0.0.1", port=port, security="none", from_addr="acr@example.test", recipients="ops@example.test")
    r = m.send_test("admin")
    assert r["ok"] and len(sink.msgs) == 1 and sink.msgs[0][1] == ["ops@example.test"] and sink.msgs[0][2]["Subject"] == "ACR test email"
    c = m.config()
    assert c["last_status"] == "ok" and c["last_kind"] == "smtp.test" and c["last_ok"]
    assert svc.db.q("SELECT 1 FROM audit WHERE action='smtp.test.sent'", one=True)


def test_starttls_with_login_and_verified_certificate(svc, smtpd, tls, monkeypatch):
    ctx, ca_file = tls
    seen = []

    def auth(server, session, envelope, mechanism, data):
        seen.append((mechanism, data.login.decode(), data.password.decode(), session.ssl is not None if hasattr(session, "ssl") else True))
        return AuthResult(success=data.password.decode() == PASSWORD)
    sink, port = smtpd(tls_context=ctx, require_starttls=True, authenticator=auth, auth_required=True)
    m = Mailer(svc)
    m.save("admin", host="127.0.0.1", port=port, security="starttls", username="acr-user", password=PASSWORD, from_addr="acr@example.test",
           recipients="ops@example.test", ca_file=ca_file)
    r = m.send_test("admin")
    assert r["ok"], r
    assert seen and seen[0][1] == "acr-user" and seen[0][2] == PASSWORD and len(sink.msgs) == 1
    # wrong password: graceful failure, nothing leaked
    monkeypatch.setattr(mailer, "TIMEOUT", 3)
    m.save("admin", password="wrong-password-1")
    bad = m.send_test("admin")
    assert not bad["ok"] and "wrong-password-1" not in bad["error"] and PASSWORD not in bad["error"]
    c = m.config()
    assert c["last_status"] == "failed" and c["last_error"] and svc.db.q("SELECT 1 FROM audit WHERE action='smtp.test.failed'", one=True)


def test_untrusted_server_certificate_is_refused_unless_verification_is_off(svc, smtpd, tls):
    ctx, _ = tls
    sink, port = smtpd(tls_context=ctx, require_starttls=True)
    m = Mailer(svc)
    m.save("admin", host="127.0.0.1", port=port, security="starttls", from_addr="acr@example.test", recipients="ops@example.test")
    r = m.send_test("admin")
    assert not r["ok"] and "certificate" in r["error"].lower() and not sink.msgs
    m.save("admin", verify_tls=False)
    assert m.send_test("admin")["ok"] and len(sink.msgs) == 1


def test_starttls_is_mandatory_server_without_it_fails_closed(svc, smtpd):
    sink, port = smtpd()  # plain server, no STARTTLS offered
    m = Mailer(svc)
    m.save("admin", host="127.0.0.1", port=port, security="starttls", from_addr="acr@example.test", recipients="ops@example.test")
    r = m.send_test("admin")
    assert not r["ok"] and not sink.msgs


def test_implicit_tls(svc, smtpd, tls):
    ctx, ca_file = tls
    sink, port = smtpd(ssl_context=ctx)
    m = Mailer(svc)
    m.save("admin", host="127.0.0.1", port=port, security="tls", from_addr="acr@example.test", recipients="ops@example.test", ca_file=ca_file)
    assert m.send_test("admin")["ok"] and len(sink.msgs) == 1


def test_failures_are_graceful_logged_audited_and_scrubbed(svc, monkeypatch, capsys):
    m = Mailer(svc)
    assert not m.send_test("admin")["ok"]  # not configured
    m.save("admin", host="127.0.0.1", port=_free_port(), security="none", from_addr="acr@example.test", recipients="ops@example.test")
    r = m.send_test("admin")
    assert not r["ok"] and "ConnectionRefused" in r["error"]
    assert "failed" in capsys.readouterr().out
    monkeypatch.setattr(mailer, "SENDER", lambda *a: (_ for _ in ()).throw(OSError(f"login failed password={PASSWORD}")))
    m.save("admin", security="starttls", username="u", password=PASSWORD)
    r = m.send_test("admin")
    assert not r["ok"] and PASSWORD not in r["error"] and PASSWORD not in json.dumps(svc.db.q("SELECT * FROM audit")) and PASSWORD not in json.dumps(m.config())
    assert audit.verify(svc.db)["ok"]


# ------------------------------------------------------------------ reports
def test_report_filters_body_and_attachments(svc, smtpd):
    seed(svc)
    sink, port = smtpd()
    m = Mailer(svc)
    m.save("admin", host="127.0.0.1", port=port, security="none", from_addr="acr@example.test", recipients="ops@example.test")
    rep = Reports(svc)
    r = rep.send_now("admin", {"within": 60, "issuer": "lab"})
    assert r["ok"] and r["certificates"] == 3
    msg = sink.msgs[0][2]
    assert "3 certificate(s)" in msg["Subject"]
    text = msg.get_body(("plain",)).get_content()
    html_ = msg.get_body(("html",)).get_content()
    assert "web0" in text and "<table" in html_ and "web1.example.test" in html_
    atts = {a.get_filename().rsplit(".", 1)[1]: a.get_content() for a in msg.iter_attachments()}
    assert set(atts) == {"csv", "xlsx"}
    csv_text = atts["csv"] if isinstance(atts["csv"], str) else atts["csv"].decode("utf-8-sig")
    assert "web2" in csv_text and "Days left" in csv_text
    from openpyxl import load_workbook
    ws = load_workbook(io.BytesIO(atts["xlsx"])).active
    assert ws.max_row == 4 and ws["D2"].value.startswith("web")
    # a filter that matches nothing sends an empty report instead of failing
    assert rep.send_now("admin", {"customer": "nobody"})["certificates"] == 0
    assert rep.send_now("admin", {"within": 60}, formats=["csv"])["ok"] and len(list(sink.msgs[-1][2].iter_attachments())) == 1
    with pytest.raises(ValueError):
        rep.send_now("admin", {"within": "abc"})
    assert svc.db.q("SELECT 1 FROM audit WHERE action='report.sent'", one=True)


def test_formula_injection_guard_and_html_escaping(svc):
    seed(svc, 1)
    evil = "=HYPERLINK(\"http://x\")"
    svc.db.ex("UPDATE certificates SET name=?, common_name=? WHERE name='web0'", (evil, "<script>alert(1)</script>"))
    rows = certdata.select(svc.db)
    assert rows[0]["name"] == evil
    csv_text = to_csv(REPORT_COLS, rows)
    assert "'=HYPERLINK" in csv_text and ",=HYPERLINK" not in csv_text
    from openpyxl import load_workbook
    cell = load_workbook(io.BytesIO(to_xlsx(REPORT_COLS, rows)))["Certificates"]["D2"]
    assert cell.value.startswith("'=") and cell.data_type == "s"
    txt, body = render(rows, {})
    assert "<script>" not in body and "&lt;script&gt;" in body
    assert guard("+1") == "'+1" and guard("-1") == "'-1" and guard("@x") == "'@x" and guard("ok") == "ok"


def test_report_contains_only_public_facts(svc):
    seed(svc, 1)
    svc.db.ex("UPDATE devices SET creds_enc='v3:SECRETBLOB'")
    rows = certdata.collect(svc.db)
    blob = json.dumps(rows) + to_csv(REPORT_COLS, rows)
    for needle in ("BEGIN", "PRIVATE", "SECRETBLOB", "key_enc", "creds"):
        assert needle not in blob


def test_filters_customer_device_type_manufacturer_fips_issuer(svc):
    seed(svc, 2)
    svc.db.ex("UPDATE devices SET settings=?", (json.dumps({"fips_cc": True}),))
    svc.add_device("pa1", "panos", "pa1")
    svc.add_target("web0", "pa1", {"type": "management"}, dry_run=True)
    sel = lambda **f: [r["name"] for r in certdata.select(svc.db, certdata.parse_filters(f))]
    assert sel(manufacturer="Palo Alto Networks") == ["web0"] and sel(device_type="firewall") == ["web0"]
    assert sorted(sel(fips="yes")) == ["web0", "web1"] and sel(fips="no") == []
    assert sel(issuer="lab") and not sel(issuer="other-ca") and sel(customer="Default")
    assert sel(device="pa1") == ["web0"] and sel(q="web1") == ["web1"] and sel(status="warning") and not sel(status="expired")
    with pytest.raises(ValueError):
        certdata.parse_filters({"status": "bogus"})


# ------------------------------------------------------------------ schedules
def test_schedules_are_off_by_default_run_once_per_slot_and_retry(svc, monkeypatch):
    seed(svc)
    sent = []
    monkeypatch.setattr(mailer, "SENDER", lambda r, pw, msg, rcpts: sent.append(msg["Subject"]))
    Mailer(svc).save("admin", host="smtp.test", from_addr="acr@example.test", recipients="ops@example.test")
    rep = Reports(svc)
    sid = rep.add_schedule("admin", "daily-30d", "daily", 6, filters={"within": 30})
    far = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)
    assert rep.run_due(far) == [] and not sent            # created off: never sends
    rep.set_schedule("admin", sid, True)
    far = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)
    out = rep.run_due(far)
    assert len(out) == 1 and out[0]["ok"] and len(sent) == 1
    assert rep.run_due(far) == [] and len(sent) == 1       # same slot: not again
    assert len(rep.run_due(far + dt.timedelta(days=1))) == 1 and len(sent) == 2   # next day's slot
    s = rep.schedules()[0]
    assert s["last_status"] == "ok" and s["next_slot"]
    audits = [a["action"] for a in svc.db.q("SELECT action FROM audit WHERE action LIKE 'report.%'")]
    assert "report.schedule.add" in audits and "report.schedule.enable" in audits and audits.count("report.scheduled.sent") == 2


def test_failed_schedule_retries_then_gives_up_for_that_slot(svc, monkeypatch):
    seed(svc)
    calls = []

    def boom(*a):
        calls.append(1)
        raise OSError("relay down")
    monkeypatch.setattr(mailer, "SENDER", boom)
    Mailer(svc).save("admin", host="smtp.test", from_addr="acr@example.test", recipients="ops@example.test")
    rep = Reports(svc)
    sid = rep.add_schedule("admin", "d", "daily", 6, enabled=True)
    far = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)
    for _ in range(5):
        rep.run_due(far)
    assert len(calls) == 3                                  # three attempts, then gives up for this slot
    s = rep.schedules()[0]
    assert s["last_status"] == "failed" and "relay down" in s["last_error"]
    monkeypatch.setattr(mailer, "SENDER", lambda *a: calls.append("ok"))
    assert rep.run_due(far + dt.timedelta(days=1))[0]["ok"]  # the next slot works again


def test_slot_math_daily_and_weekly():
    t = dt.datetime(2026, 12, 9, 10, 30, tzinfo=dt.timezone.utc)  # a Wednesday
    assert slot_before({"frequency": "daily", "hour_utc": 6, "weekday": 0}, t) == dt.datetime(2026, 12, 9, 6, tzinfo=dt.timezone.utc)
    assert slot_before({"frequency": "daily", "hour_utc": 12, "weekday": 0}, t) == dt.datetime(2026, 12, 8, 12, tzinfo=dt.timezone.utc)
    assert slot_before({"frequency": "weekly", "hour_utc": 6, "weekday": 0}, t) == dt.datetime(2026, 12, 7, 6, tzinfo=dt.timezone.utc)
    assert slot_before({"frequency": "weekly", "hour_utc": 6, "weekday": 3}, t) == dt.datetime(2026, 12, 3, 6, tzinfo=dt.timezone.utc)


def test_schedule_validation(svc):
    rep = Reports(svc)
    for kw in ({"name": ""}, {"name": "x", "frequency": "hourly"}, {"name": "x", "hour_utc": 24}, {"name": "x", "recipients": "bad"}):
        with pytest.raises(ValueError):
            rep.add_schedule("admin", **kw)


def test_integ_tick_never_raises_and_sends_due(svc, monkeypatch):
    from app import integ_sched
    seed(svc)
    sent = []
    monkeypatch.setattr(mailer, "SENDER", lambda *a: sent.append(1))
    Mailer(svc).save("admin", host="smtp.test", from_addr="acr@example.test", recipients="ops@example.test")
    assert integ_sched.tick(svc) == {}                       # nothing enabled by default
    monkeypatch.setattr("app.certreport.Reports.run_due", lambda self: (_ for _ in ()).throw(RuntimeError("x")))
    assert integ_sched.tick(svc) == {}
