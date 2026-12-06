"""SMTP settings and sending, configured by an admin (GUI, API or CLI) and stored in the database.

  * Security: STARTTLS (default, port 587), implicit TLS (465) or none. "none" is allowed for an internal relay but is never
    used with a login: ACR refuses to send a username or password without TLS, and the GUI warns.
  * The password is write-only: sealed with the vault key (AES-256-GCM, same as device credentials), never returned by an API,
    never logged, never put in the audit log. Errors are scrubbed of it before they are stored or shown.
  * Every settings change, test email and send is audited (field names only, never values of secrets).
  * A failed send never raises into the scheduler: it is logged, audited and kept as "last status".
  * The older environment-variable sender in reports.py (ACR_SMTP_*, per-run reports) is unchanged and independent.
"""
from __future__ import annotations

import json
import re
import smtplib
import socket
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

from . import audit, integ_db
from .reports import redact
from .util import now_iso

SECURITY = ("starttls", "tls", "none")
MAX_RECIPIENTS = 50
TIMEOUT = 30  # seconds for connect and every SMTP step
_ADDR = re.compile(r"^[A-Za-z0-9._%+'\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$|^[A-Za-z0-9._%+'\-]+@(localhost|[A-Za-z0-9\-]+)$")
SENDER = None  # tests may replace: callable(cfg_dict, password, message, recipients)


class MailError(Exception):
    pass


def clean_addr(a: str) -> str:
    a = (a or "").strip()
    if not a or any(c in a for c in "\r\n\0,;<> ") or not _ADDR.match(a) or len(a) > 254:
        raise ValueError(f"not a valid email address: {a[:60]!r}")
    return a


def clean_list(v) -> list[str]:
    items = re.split(r"[\s,;]+", v) if isinstance(v, str) else list(v or [])
    out = []
    for x in items:
        x = str(x).strip()
        if x:
            a = clean_addr(parseaddr(x)[1] or x)
            if a.lower() not in {o.lower() for o in out}:
                out.append(a)
    if len(out) > MAX_RECIPIENTS:
        raise ValueError(f"at most {MAX_RECIPIENTS} recipients")
    return out


class Mailer:
    def __init__(self, svc):
        self.svc, self.db = svc, svc.db
        integ_db.ensure(self.db)

    # ---------------------------------------------------------------- settings
    def _row(self) -> dict:
        r = self.db.q("SELECT * FROM smtp_config WHERE id=1", one=True)
        if not r:
            self.db.ex("INSERT OR IGNORE INTO smtp_config(id) VALUES(1)")
            r = self.db.q("SELECT * FROM smtp_config WHERE id=1", one=True)
        return r

    def config(self) -> dict:
        """Public view: everything except the password, which is only reported as set / not set."""
        r = self._row()
        return {"host": r["host"], "port": r["port"], "security": r["security"], "username": r["username"], "password_set": bool(r["password_enc"]),
                "from_addr": r["from_addr"], "recipients": json.loads(r["recipients"] or "[]"), "verify_tls": bool(r["verify_tls"]),
                "ca_file": r["ca_file"], "configured": bool(r["host"] and r["from_addr"]),
                "warning": "Plain SMTP: mail (and report contents) cross the network unencrypted. Use only to a trusted internal relay." if r["security"] == "none" else "",
                "last_status": r["last_status"], "last_kind": r["last_kind"], "last_attempt": r["last_attempt"], "last_ok": r["last_ok"],
                "last_error": r["last_error"], "updated": r["updated"], "updated_by": r["updated_by"]}

    def save(self, actor: str, host=None, port=None, security=None, username=None, password=None, clear_password=False,
             from_addr=None, recipients=None, verify_tls=None, ca_file=None) -> dict:
        cur = self._row()
        new = dict(cur)
        if host is not None:
            h = host.strip()
            if h and not re.match(r"^[A-Za-z0-9.\-:\[\]]{1,253}$", h):
                raise ValueError("host must be a DNS name or IP address")
            new["host"] = h
        if port is not None:
            p = int(port)
            if not 1 <= p <= 65535:
                raise ValueError("port must be 1-65535")
            new["port"] = p
        if security is not None:
            if security not in SECURITY:
                raise ValueError(f"security must be one of {SECURITY}")
            new["security"] = security
        if username is not None:
            if any(c in username for c in "\r\n\0") or len(username) > 254:
                raise ValueError("invalid username")
            new["username"] = username.strip()
        if from_addr is not None:
            new["from_addr"] = clean_addr(from_addr) if from_addr.strip() else ""
        if recipients is not None:
            new["recipients"] = json.dumps(clean_list(recipients))
        if verify_tls is not None:
            new["verify_tls"] = int(bool(verify_tls))
        if ca_file is not None:
            if any(c in ca_file for c in "\r\n\0"):
                raise ValueError("invalid CA file path")
            new["ca_file"] = ca_file.strip()
        pw_change = None
        if clear_password:
            new["password_enc"], pw_change = None, "cleared"
        elif password:
            if len(password) > 512 or "\n" in password or "\r" in password:
                raise ValueError("invalid password")
            new["password_enc"], pw_change = self.svc.vault.seal(password), "changed"
        if new["security"] == "none" and (new["password_enc"] or new["username"]):
            raise ValueError("ACR will not send a username or password without TLS: choose STARTTLS or implicit TLS, or clear the login for an open internal relay")
        changed = sorted(k for k in ("host", "port", "security", "username", "from_addr", "recipients", "verify_tls", "ca_file") if new[k] != cur[k])
        if pw_change:
            changed.append("password " + pw_change)
        self.db.ex("UPDATE smtp_config SET host=?, port=?, security=?, username=?, password_enc=?, from_addr=?, recipients=?, verify_tls=?, ca_file=?, updated=?, updated_by=? WHERE id=1",
                   (new["host"], new["port"], new["security"], new["username"], new["password_enc"], new["from_addr"], new["recipients"],
                    new["verify_tls"], new["ca_file"], now_iso(), actor))
        audit.record(self.db, actor, "smtp.config", "smtp", {"changed": changed, "security": new["security"], "host": new["host"], "port": new["port"],
                                                            "plain_smtp": new["security"] == "none"})
        return self.config()

    # ---------------------------------------------------------------- sending
    def _scrub(self, text: str, password: str | None) -> str:
        t = str(text)
        if password:
            t = t.replace(password, "***")
        return redact(t)[:300]

    def _deliver(self, r: dict, password: str | None, msg: EmailMessage, rcpts: list[str]) -> None:
        if SENDER:
            return SENDER(r, password, msg, rcpts)
        ctx = ssl.create_default_context(cafile=r["ca_file"] or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not r["verify_tls"]:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        if r["security"] == "tls":
            s = smtplib.SMTP_SSL(r["host"], r["port"], context=ctx, timeout=TIMEOUT)
        else:
            s = smtplib.SMTP(r["host"], r["port"], timeout=TIMEOUT)
        try:
            s.ehlo()
            if r["security"] == "starttls":
                s.starttls(context=ctx)  # mandatory: if the server will not upgrade, the send fails rather than going in clear
                s.ehlo()
            if r["username"] and password:
                s.login(r["username"], password)
            s.send_message(msg, from_addr=r["from_addr"], to_addrs=rcpts)
        finally:
            try:
                s.quit()
            except Exception:
                pass

    def send(self, actor: str, kind: str, msg: EmailMessage, recipients: list[str] | None = None, audit_detail: dict | None = None) -> dict:
        """Send one message with the saved settings. Never raises: returns {"ok", "error", "recipients"} and records the outcome."""
        r = self._row()
        rcpts = recipients if recipients is not None else json.loads(r["recipients"] or "[]")
        password = None
        try:
            if not r["host"] or not r["from_addr"]:
                raise MailError("SMTP is not set up yet (host and from address are required)")
            if not rcpts:
                raise MailError("no recipients: add default recipients or give at least one address")
            password = self.svc.vault.open(r["password_enc"]).decode() if r["password_enc"] else None
            msg["From"], msg["To"] = r["from_addr"], ", ".join(rcpts)
            msg["Date"], msg["Message-ID"] = formatdate(localtime=False), make_msgid(domain="acr.invalid")
            self._deliver(r, password, msg, rcpts)
        except (MailError, OSError, smtplib.SMTPException, ssl.SSLError, socket.timeout, ValueError) as e:
            err = self._scrub(f"{type(e).__name__}: {e}" if not isinstance(e, MailError) else str(e), password)
            self.db.ex("UPDATE smtp_config SET last_status='failed', last_kind=?, last_attempt=?, last_error=? WHERE id=1", (kind, now_iso(), err))
            audit.record(self.db, actor, f"{kind}.failed", "smtp", {"error": err, "recipients": len(rcpts), **(audit_detail or {})})
            print(f"ACR email {kind} failed: {err}")
            return {"ok": False, "error": err, "recipients": rcpts}
        self.db.ex("UPDATE smtp_config SET last_status='ok', last_kind=?, last_attempt=?, last_ok=?, last_error='' WHERE id=1", (kind, now_iso(), now_iso()))
        audit.record(self.db, actor, f"{kind}.sent", "smtp", {"recipients": len(rcpts), "to": rcpts, **(audit_detail or {})})
        return {"ok": True, "error": "", "recipients": rcpts}

    def send_test(self, actor: str, to: str | None = None) -> dict:
        try:
            rcpts = clean_list(to) if to else None
        except ValueError as e:
            return {"ok": False, "error": str(e), "recipients": []}
        msg = EmailMessage()
        msg["Subject"] = "ACR test email"
        msg.set_content("This is a test message from Auto-Certificate-Renewal. If you can read it, SMTP is set up correctly.\n"
                        "No certificate data is in this message.")
        return self.send(actor, "smtp.test", msg, rcpts)
