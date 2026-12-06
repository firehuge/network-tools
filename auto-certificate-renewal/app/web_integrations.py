"""Admin page Settings > Integrations: SMTP + email reports, central revocation checking, monitoring API tokens.
Admin only (the same 'settings' permission as the rest of Settings), CSRF-protected, every change audited, secrets write-only.

Kept in its own module and template partial so the GUI redesign can pull it in with one line (see docs/integrations/README.md):
`{% include "_integrations_sections.html" %}` inside its Settings page, plus a nav link to /settings/integrations.
"""
from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import certdata
from .apitokens import DEFAULT_DAYS, SCOPES, Tokens
from .certreport import Reports
from .mailer import Mailer
from .revcheck import RevCheck

FLASH = {"smtp-saved": "SMTP settings saved.", "test-sent": "Test email sent.", "test-failed": "Test email failed: see the status line below.",
         "report-sent": "Report sent.", "report-failed": "Report failed: see the status line below.", "sched-saved": "Schedule saved.",
         "sched-removed": "Schedule removed.", "rev-saved": "Revocation settings saved.", "rev-ran": "Revocation check finished.",
         "mon-saved": "Monitoring API setting saved.", "token-revoked": "Token revoked.", "error": "That did not work: see the message below."}


def register(app, svc, page, user, csrf_ok, guard):
    mail, reports, rev, tokens = Mailer(svc), Reports(svc), RevCheck(svc), Tokens(svc)

    from .web import TEMPLATES

    def _rev_for(cid):
        v = svc.latest_version(cid)
        return svc.db.q("SELECT * FROM revocation_status WHERE source='managed' AND version_id=?", (v["id"],), one=True) if v else None
    TEMPLATES.env.globals["revocation_for"] = _rev_for  # used by _revocation_badge.html on the certificate page

    def admin(u):
        return guard(u, "settings")

    def ctx(**kw):
        c = dict(smtp=mail.config(), schedules=reports.schedules(), revcfg=rev.config(), rev_rows=rev.status_rows(), issuers=[r["name"] for r in svc.db.q("SELECT name FROM issuers ORDER BY name")],
                    mon_enabled=tokens.enabled(), mon_tokens=tokens.list(), mon_allowlist=", ".join(tokens.metrics_allowlist()), mon_rate=tokens.rate_per_min(),
                    scopes=SCOPES, default_days=DEFAULT_DAYS, base="/api/v1/monitor", rev_states=certdata.REVOCATION_STATES, statuses=certdata.STATUSES,
                    flash_msg=None, error=None, new_token=None)
        c.update(kw)
        return c

    def show(request, u, **kw):
        c = ctx(**kw)
        q = request.query_params.get("msg")
        c["flash_msg"] = c["flash_msg"] or FLASH.get(q or "")
        return page(request, "integrations.html", crumbs=[("Settings", "/settings"), ("Integrations", None)], **c)

    async def form(request, u):
        f = await request.form()
        csrf_ok(request, f.get("csrf", ""))
        admin(u)
        return f

    def back(msg, anchor=""):
        return RedirectResponse(f"/settings/integrations?msg={msg}#{anchor}", 303)

    def fail(request, u, e):
        return show(request, u, error=str(e))

    @app.get("/settings/integrations")
    def integrations(request: Request, u=Depends(user)):
        admin(u)
        return show(request, u)

    # ------------------------------------------------------------------ SMTP
    @app.post("/settings/integrations/smtp")
    async def smtp_save(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            mail.save(u, host=f.get("host", ""), port=f.get("port") or 587, security=f.get("security", "starttls"), username=f.get("username", ""),
                      password=f.get("password") or None, clear_password=f.get("clear_password") == "on", from_addr=f.get("from_addr", ""),
                      recipients=f.get("recipients", ""), verify_tls=f.get("verify_tls") == "on", ca_file=f.get("ca_file", ""))
        except ValueError as e:
            return fail(request, u, e)
        return back("smtp-saved", "smtp")

    @app.post("/settings/integrations/smtp/test")
    async def smtp_test(request: Request, u=Depends(user)):
        f = await form(request, u)
        r = mail.send_test(u, (f.get("to") or "").strip() or None)
        return back("test-sent" if r["ok"] else "test-failed", "smtp")

    # ------------------------------------------------------------------ reports
    def filters_from(f):
        return certdata.parse_filters({k: f.get(k) for k in certdata.FILTER_KEYS})

    @app.post("/settings/integrations/report/send")
    async def report_send(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            r = reports.send_now(u, filters_from(f), f.get("to") or None, [x for x in ("csv", "xlsx") if f.get("fmt_" + x) == "on"] or ["csv", "xlsx"])
        except ValueError as e:
            return fail(request, u, e)
        return back("report-sent" if r["ok"] else "report-failed", "reports")

    @app.post("/settings/integrations/report/schedules")
    async def sched_add(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            reports.add_schedule(u, f.get("name", ""), f.get("frequency", "daily"), int(f.get("hour_utc") or 6), int(f.get("weekday") or 0), filters_from(f),
                                 f.get("to") or None, [x for x in ("csv", "xlsx") if f.get("fmt_" + x) == "on"] or ["csv", "xlsx"], f.get("enabled") == "on")
        except ValueError as e:
            return fail(request, u, e)
        return back("sched-saved", "reports")

    @app.post("/settings/integrations/report/schedules/{sid}/enabled")
    async def sched_toggle(request: Request, sid: int, u=Depends(user)):
        f = await form(request, u)
        try:
            reports.set_schedule(u, sid, f.get("enabled") == "1")
        except ValueError as e:
            raise HTTPException(404, str(e))
        return back("sched-saved", "reports")

    @app.post("/settings/integrations/report/schedules/{sid}/delete")
    async def sched_delete(request: Request, sid: int, u=Depends(user)):
        await form(request, u)
        try:
            reports.delete_schedule(u, sid)
        except ValueError as e:
            raise HTTPException(404, str(e))
        return back("sched-removed", "reports")

    # ------------------------------------------------------------------ revocation
    @app.post("/settings/integrations/revocation")
    async def rev_save(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            rev.set_config(u, enabled=f.get("enabled") == "on", interval_hours=f.get("interval_hours") or 24, proxy=f.get("proxy", ""),
                           check_endpoints=f.get("endpoints") == "on", alert=f.get("alert") == "on", alert_recipients=f.get("alert_recipients", ""),
                           auto_renew=f.get("auto_renew") == "on")
            if f.get("override_issuer"):
                rev.set_override(u, f["override_issuer"], f.get("override_ocsp", ""), f.get("override_crl", ""))
        except ValueError as e:
            return fail(request, u, e)
        return back("rev-saved", "revocation")

    @app.post("/settings/integrations/revocation/run")
    async def rev_run(request: Request, u=Depends(user)):
        await form(request, u)
        from fastapi.concurrency import run_in_threadpool
        await run_in_threadpool(lambda: rev.run(u))
        return back("rev-ran", "revocation")

    # ------------------------------------------------------------------ monitoring API
    @app.post("/settings/integrations/monitor")
    async def mon_save(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            tokens.set_enabled(u, f.get("enabled") == "on")
            tokens.set_metrics_allowlist(u, f.get("allowlist", ""))
        except ValueError as e:
            return fail(request, u, e)
        return back("mon-saved", "monitoring")

    @app.post("/settings/integrations/monitor/tokens")
    async def token_create(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            t = tokens.create(u, f.get("name", ""), [s for s in SCOPES if f.get("scope_" + s.replace(":", "_")) == "on"], int(f.get("days") or DEFAULT_DAYS),
                              [x for x in (f.get("ips") or "").replace(",", " ").split() if x])
        except ValueError as e:
            return fail(request, u, e)
        return show(request, u, new_token=t)  # rendered once, never stored or redirected

    @app.post("/settings/integrations/monitor/tokens/{tid}/revoke")
    async def token_revoke(request: Request, tid: int, u=Depends(user)):
        await form(request, u)
        try:
            tokens.revoke(u, tid)
        except ValueError as e:
            raise HTTPException(404, str(e))
        return back("token-revoked", "monitoring")
