"""Emailed certificate reports: on demand or on a schedule (daily or weekly, off by default).

A report is the certificates that match a filter (expiring within N days, customer, device type, manufacturer, issuer, FIPS,
status, revocation) as an HTML + plain-text body with a CSV and an .xlsx attachment. Only public certificate facts are
included (see certdata.py). Schedules run from the existing scheduler pass (`integ_sched.tick`); a failed send is retried on
the next pass (max 3 per slot), logged, audited and shown as the schedule's last status.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from . import audit, certdata, integ_db
from .mailer import Mailer, clean_list
from .reportfiles import REPORT_COLS, to_csv, to_xlsx
from .util import now, now_iso, parse_iso

FORMATS = ("csv", "xlsx")
FREQUENCIES = ("daily", "weekly")
MAX_BODY_ROWS = 100
MAX_ATTEMPTS = 3
_CLS = {"expired": "#b91c1c", "critical": "#b91c1c", "warning": "#b45309", "ok": "#15803d", "pending": "#6b7280"}


def describe_filters(f: dict) -> str:
    if not f:
        return "all certificates"
    names = {"within": "expiring within {} days", "status": "status {}", "q": "matching '{}'", "customer": "customer {}", "device_type": "device type {}",
             "manufacturer": "manufacturer {}", "issuer": "issuer {}", "fips": "FIPS devices: {}", "key_type": "key type {}", "device": "device {}",
             "revocation": "revocation {}"}
    return ", ".join(names[k].format(("yes" if v else "no") if k == "fips" else v) for k, v in f.items() if k in names)


def render(rows: list[dict], f: dict, title: str = "Certificate report") -> tuple[str, str]:
    """(plain text, html) bodies. Every cell is HTML-escaped; the body lists the first MAX_BODY_ROWS, attachments hold all."""
    s = certdata.summary(rows)
    head = f"{title}: {describe_filters(f)}"
    st = s["by_status"]
    line = (f"{s['total']} certificate(s): {st['expired']} expired, {st['critical']} critical (7 days or less), "
            f"{st['warning']} warning (30 days or less), {st['ok']} ok, {st['pending']} pending")
    rv = {}
    for r in rows:
        rv[r.get("revocation_status") or "not checked"] = rv.get(r.get("revocation_status") or "not checked", 0) + 1
    rline = "Revocation: " + ", ".join(f"{n} {k}" for k, n in sorted(rv.items()))
    shown = rows[:MAX_BODY_ROWS]
    txt = [head, "", line, rline, ""]
    for r in shown:
        d = "n/a" if r["days_remaining"] is None else f"{r['days_remaining']} d"
        txt.append(f"[{r['status'].upper():8}] {d:>7}  {r['name']}  ({r['common_name']})  on {r['device'] or '-'}  revocation: {r.get('revocation_status') or 'not checked'}")
    if len(rows) > len(shown):
        txt.append(f"... and {len(rows) - len(shown)} more (see the attachments)")
    e = html.escape
    tr = "".join(
        f"<tr><td style='color:{_CLS.get(r['status'], '#000')};font-weight:600'>{e(r['status'])}</td><td>{e(str(r['days_remaining'])) if r['days_remaining'] is not None else ''}</td>"
        f"<td>{e(r['name'])}</td><td>{e(r['common_name'])}</td><td>{e(r['device'] or '')}</td><td>{e(r['customer'])}</td><td>{e(r['issuer'])}</td>"
        f"<td>{e((r['not_after'] or '')[:10])}</td>"
        f"<td style='color:{'#b91c1c' if r.get('revocation_status') in ('revoked',) else '#000'}'>{e(r.get('revocation_status') or 'not checked')}</td></tr>" for r in shown)
    body = (f"<html><body style='font-family:Segoe UI,Arial,sans-serif;font-size:14px'><h2>{e(title)}</h2><p>{e(describe_filters(f))}</p>"
            f"<p>{e(line)}<br>{e(rline)}</p><table cellpadding='5' cellspacing='0' border='1' style='border-collapse:collapse;border-color:#ccc'>"
            "<tr style='background:#1f3157;color:#fff'><th>Status</th><th>Days</th><th>Certificate</th><th>Common name</th><th>Installed on</th><th>Customer</th>"
            f"<th>Issuer</th><th>Expires</th><th>Revocation</th></tr>{tr}</table>"
            + (f"<p>... and {len(rows) - len(shown)} more (see the attachments).</p>" if len(rows) > len(shown) else "")
            + "<p style='color:#666;font-size:12px'>Sent by Auto-Certificate-Renewal. Public certificate facts only: no keys or credentials.</p></body></html>")
    return "\n".join(txt) + "\n", body


def build_message(rows: list[dict], f: dict, formats=FORMATS, title: str = "ACR certificate report") -> EmailMessage:
    txt, body = render(rows, f, title)
    s = certdata.summary(rows)["by_status"]
    msg = EmailMessage()
    msg["Subject"] = f"{title}: {len(rows)} certificate(s), {s['expired'] + s['critical']} need attention"
    msg.set_content(txt)
    msg.add_alternative(body, subtype="html")
    stamp = now().strftime("%Y%m%d")
    if "csv" in formats:
        msg.add_attachment(to_csv(REPORT_COLS, rows).encode("utf-8-sig"), maintype="text", subtype="csv", filename=f"acr-certificates-{stamp}.csv")
    if "xlsx" in formats:
        msg.add_attachment(to_xlsx(REPORT_COLS, rows), maintype="application", subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                           filename=f"acr-certificates-{stamp}.xlsx")
    return msg


def slot_before(sched: dict, at: datetime) -> datetime:
    """Most recent scheduled moment at or before `at` (UTC)."""
    s = at.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0, hour=sched["hour_utc"])
    if s > at:
        s -= timedelta(days=1)
    if sched["frequency"] == "weekly":
        s -= timedelta(days=(s.weekday() - sched["weekday"]) % 7)
    return s


class Reports:
    def __init__(self, svc):
        self.svc, self.db = svc, svc.db
        integ_db.ensure(self.db)
        self.mail = Mailer(svc)

    # ------------------------------------------------------------------ on demand
    def send_now(self, actor: str, filters: dict | None = None, recipients=None, formats=FORMATS, title: str = "ACR certificate report") -> dict:
        f = certdata.parse_filters(filters or {})
        fm = [x for x in formats if x in FORMATS]
        rcpts = clean_list(recipients) if recipients else None
        rows = certdata.select(self.db, f)
        res = self.mail.send(actor, "report", build_message(rows, f, fm, title), rcpts, {"filters": f, "certificates": len(rows), "formats": fm})
        return {**res, "certificates": len(rows)}

    # ------------------------------------------------------------------ schedules
    def schedules(self) -> list[dict]:
        out = []
        for r in self.db.q("SELECT * FROM report_schedules ORDER BY name"):
            out.append({**r, "enabled": bool(r["enabled"]), "filters": json.loads(r["filters"]), "recipients": json.loads(r["recipients"]),
                        "formats": json.loads(r["formats"]), "next_slot": self._next(r)})
        return out

    @staticmethod
    def _next(r) -> str | None:
        if not r["enabled"]:
            return None
        s = slot_before({"hour_utc": r["hour_utc"], "weekday": r["weekday"], "frequency": r["frequency"]}, now())
        step = timedelta(days=7 if r["frequency"] == "weekly" else 1)
        return (s + step).isoformat(timespec="minutes")

    def add_schedule(self, actor: str, name: str, frequency: str = "daily", hour_utc: int = 6, weekday: int = 0, filters=None, recipients=None,
                     formats=FORMATS, enabled: bool = False) -> int:
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise ValueError("a schedule needs a name (up to 80 characters)")
        if frequency not in FREQUENCIES:
            raise ValueError("frequency must be daily or weekly")
        if not (0 <= int(hour_utc) <= 23 and 0 <= int(weekday) <= 6):
            raise ValueError("hour must be 0-23 (UTC) and weekday 0-6 (0 = Monday)")
        f = certdata.parse_filters(filters or {})
        fm = [x for x in formats if x in FORMATS]
        sid = self.db.ex("INSERT INTO report_schedules(name,enabled,frequency,weekday,hour_utc,filters,recipients,formats,created) VALUES(?,?,?,?,?,?,?,?,?)",
                         (name, int(enabled), frequency, int(weekday), int(hour_utc), json.dumps(f), json.dumps(clean_list(recipients or [])), json.dumps(fm), now_iso()))
        audit.record(self.db, actor, "report.schedule.add", name, {"frequency": frequency, "hour_utc": int(hour_utc), "weekday": int(weekday), "filters": f, "enabled": bool(enabled)})
        return sid

    def set_schedule(self, actor: str, ref, enabled: bool) -> None:
        r = self.db.q("SELECT * FROM report_schedules WHERE id=? OR name=?", (ref if str(ref).isdigit() else -1, str(ref)), one=True)
        if not r:
            raise ValueError(f"no report schedule {ref}")
        self.db.ex("UPDATE report_schedules SET enabled=?, attempts=0, created=CASE WHEN ? THEN ? ELSE created END WHERE id=?",
                   (int(enabled), int(enabled), now_iso(), r["id"]))  # re-anchored on enable so a past slot never fires retroactively
        audit.record(self.db, actor, "report.schedule.enable" if enabled else "report.schedule.disable", r["name"], {})

    def delete_schedule(self, actor: str, ref) -> None:
        r = self.db.q("SELECT * FROM report_schedules WHERE id=? OR name=?", (ref if str(ref).isdigit() else -1, str(ref)), one=True)
        if not r:
            raise ValueError(f"no report schedule {ref}")
        self.db.ex("DELETE FROM report_schedules WHERE id=?", (r["id"],))
        audit.record(self.db, actor, "report.schedule.delete", r["name"], {})

    def run_due(self, at: datetime | None = None, actor: str = "scheduler") -> list[dict]:
        """Send every enabled schedule whose slot has passed since it was created or last sent. Never raises."""
        at = at or now()
        done = []
        for r in self.db.q("SELECT * FROM report_schedules WHERE enabled=1"):
            try:
                slot = slot_before(r, at)
                anchor = max(filter(None, [parse_iso(r["created"]), parse_iso(r["last_slot"])]))
                if slot <= anchor:
                    continue
                f = json.loads(r["filters"])
                rows = certdata.select(self.db, f)
                res = self.mail.send(actor, "report.scheduled", build_message(rows, f, json.loads(r["formats"]), f"ACR {r['frequency']} report: {r['name']}"),
                                     json.loads(r["recipients"]) or None, {"schedule": r["name"], "filters": f, "certificates": len(rows)})
                if res["ok"]:
                    self.db.ex("UPDATE report_schedules SET last_slot=?, attempts=0, last_status='ok', last_attempt=?, last_error='' WHERE id=?",
                               (slot.isoformat(), now_iso(), r["id"]))
                else:
                    self.db.ex("UPDATE report_schedules SET attempts=attempts+1, last_status='failed', last_attempt=?, last_error=? WHERE id=?",
                               (now_iso(), res["error"], r["id"]))
                    if r["attempts"] + 1 >= MAX_ATTEMPTS:  # give up on this slot; next slot tries again
                        self.db.ex("UPDATE report_schedules SET last_slot=?, attempts=0 WHERE id=?", (slot.isoformat(), r["id"]))
                done.append({"schedule": r["name"], **res})
            except Exception as e:  # a bad schedule must never stop the scheduler
                print(f"ACR report schedule {r['name']}: {type(e).__name__}: {e}")
        return done
