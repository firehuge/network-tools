"""Web UI + JSON API (FastAPI). One admin login; API calls can use a bearer token instead."""
import datetime as _dt
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import audit, config, version
from .adapters import REGISTRY, kinds_for_ui
from .db import DB
from .service import Service
from .util import now, parse_iso
from .vault import Vault

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def _read_secret_file(path, data_dir, fallback_name):
    if path and Path(path).exists():
        return Path(path).read_text().strip()
    p = Path(data_dir) / fallback_name
    if not p.exists():
        old = os.umask(0o077)
        try:
            p.write_text(secrets.token_urlsafe(18) + "\n")
        finally:
            os.umask(old)
        print(f"ACR: generated {fallback_name} in the data directory (mode 600). Read it once, then change it.")
    return p.read_text().strip()


def days_left(iso):
    d = parse_iso(iso)
    return None if not d else (d - now()).total_seconds() / 86400


def create_app(cfg=None, start_scheduler=None) -> FastAPI:
    cfg = cfg or config.load()
    db = DB(cfg.db_path)
    vault = Vault.from_settings(cfg)
    svc = Service(db, vault, cfg)
    admin_pw = _read_secret_file(cfg.admin_password_file, cfg.data_dir, "initial_admin_password")
    api_token = _read_secret_file(cfg.api_token_file, cfg.data_dir, "api_token")
    session_secret = cfg.session_secret or hashlib.sha256(("acr-session" + admin_pw + api_token).encode()).hexdigest()

    from . import cryptopolicy
    fips = cryptopolicy.fips_status()
    selftest = cryptopolicy.self_test()
    if not selftest["ok"]:
        raise SystemExit(f"ACR crypto self-test failed: {selftest['tests']}")
    if fips["mode"] == "require" and not fips["validated"]:
        raise SystemExit("ACR_FIPS_MODE=require but the kernel/OpenSSL FIPS provider is not active (see docs/DESIGN.md, FIPS)")
    app = FastAPI(title="Auto-Certificate-Renewal", version=version.VERSION, docs_url="/api/docs", redoc_url=None)
    app.add_middleware(SessionMiddleware, secret_key=session_secret, same_site="strict", https_only=cfg.secure_cookies, max_age=8 * 3600)

    @app.middleware("http")
    async def _static_cache(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = version.static_cache_control(request.query_params.get("v"))
        return response

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.state.svc, app.state.cfg = svc, cfg
    app.state.fips, app.state.selftest = fips, selftest
    from . import update as _upd
    TEMPLATES.env.globals.update(v=version.info(), days_left=days_left, json=json, dry_run_only=cfg.dry_run_only, static_url=version.static_url)

    def user(request: Request):
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], api_token):
            return "api"
        u = request.session.get("user")
        if not u:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return u

    def csrf_ok(request: Request, token: str):
        if not token or not hmac.compare_digest(token, request.session.get("csrf", "-")):
            raise HTTPException(400, "form expired, reload the page")

    from .rbac import Forbidden

    def cert_team(cid):
        r = db.q("SELECT team FROM certificates WHERE id=?", (cid,), one=True)
        return {r and r["team"]}

    def guard(u, action, teams=()):
        p = svc.principal(u)
        try:
            svc.require(p, action, teams)
        except Forbidden as e:
            raise HTTPException(403, str(e))
        return p

    def page(request, name, **ctx):
        request.session.setdefault("csrf", secrets.token_urlsafe(16))
        flash = {"added": "Device added. Next: read its certificates or add a certificate for it.", "saved": "Saved.",
                 "issuing": "Getting the certificate now. Refresh in a few seconds to see it.", "reading": "Reading the device now. Refresh in a few seconds.",
                 "deploying": "Running now. Refresh in a few seconds to see the result.",
                 "password-reset": "Password reset.", "password-updated": "Password updated.",
                 "user-deleted": "User deleted."}.get(request.query_params.get("msg", ""))
        ctx.setdefault("crumbs", [])
        ctx.setdefault("error", request.query_params.get("err") or None)
        who = request.session.get("user")
        pr = svc.principal(who) if who else None
        ctx.setdefault("can_settings", bool(pr) and svc.can(pr, "settings"))  # nav only; every route still checks
        ctx.setdefault("can_users", bool(pr) and svc.can(pr, "manage_users"))
        return TEMPLATES.TemplateResponse(request, name, {"csrf": request.session["csrf"], "user": request.session.get("user"), "flash": flash,
                                                          "path": request.url.path, **ctx})

    @app.exception_handler(HTTPException)
    async def _redir(request, exc):
        if exc.status_code == 303:
            return RedirectResponse(exc.headers["Location"], 303)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": exc.detail}, exc.status_code)
        return HTMLResponse(f"<p>{exc.detail}</p><p><a href='/'>Back</a></p>", exc.status_code)

    # ---------- auth ----------
    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        return page(request, "login.html", error=None)

    @app.post("/login")
    def login(request: Request, username: str = Form(...), password: str = Form(...)):
        time.sleep(0.3)
        db_user = svc.authenticate(username, password) if svc.rbac_on() else None
        if db_user or (hmac.compare_digest(username, cfg.admin_user) and hmac.compare_digest(password, admin_pw)):
            request.session.clear()
            request.session["user"] = username
            request.session["csrf"] = secrets.token_urlsafe(16)
            audit.record(db, username, "login.ok", "", {"ip": request.client.host if request.client else ""})
            return RedirectResponse("/", 303)
        audit.record(db, username[:64], "login.failed", "", {"ip": request.client.host if request.client else ""})
        return page(request, "login.html", error="Wrong username or password.")

    @app.post("/logout")
    def logout(request: Request):
        request.session.clear()
        return RedirectResponse("/login", 303)

    @app.get("/account")
    def account_page(request: Request, u=Depends(user)):
        return page(request, "account.html", db_user=svc.get_user(u), bootstrap=u == cfg.admin_user,
                    crumbs=[("Account", None)])

    @app.post("/account")
    def account_password(request: Request, csrf: str = Form(""), current: str = Form(""),
                         new: str = Form(""), confirm: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        if new != confirm:
            return page(request, "account.html", db_user=svc.get_user(u), bootstrap=u == cfg.admin_user,
                        crumbs=[("Account", None)], error="The new passwords do not match.")
        try:
            svc.change_password(u, current, new, actor=u)
        except ValueError as e:
            return page(request, "account.html", db_user=svc.get_user(u), bootstrap=u == cfg.admin_user,
                        crumbs=[("Account", None)], error=str(e))
        return RedirectResponse("/account?msg=password-updated", 303)

    # ---------- data helpers ----------
    def cert_rows():
        rows = []
        for c in db.q("SELECT c.*, i.name issuer_name, i.kind issuer_kind, i.settings issuer_settings FROM certificates c JOIN issuers i ON i.id=c.issuer_id ORDER BY c.name"):
            v = svc.latest_version(c["id"])
            first = db.q("SELECT issued FROM cert_versions WHERE cert_id=? ORDER BY id LIMIT 1", (c["id"],), one=True)
            nver = db.q("SELECT COUNT(*) n FROM cert_versions WHERE cert_id=?", (c["id"],), one=True)["n"]
            tg = db.q("SELECT t.*, d.name device_name, d.kind device_kind FROM targets t JOIN devices d ON d.id=t.device_id WHERE t.cert_id=?", (c["id"],))
            rows.append({**c, "v": v, "first_issued": first and first["issued"], "versions": nver, "targets": tg,
                         "sans_list": json.loads(c["sans"]), "issuer_label": issuer_label(c)})
        return rows

    def issuer_label(c):
        s = json.loads(c.get("issuer_settings") or "{}")
        if c["issuer_kind"] == "acme":
            d = s.get("directory", "letsencrypt-staging")
            from .issuers.acme_issuer import LIVE_VERIFIED
            lbl = {"letsencrypt": "Let's Encrypt", "letsencrypt-staging": "Let's Encrypt (staging)"}.get(d, "ACME: " + d)
            return lbl if d in LIVE_VERIFIED or d.startswith("http") else lbl + " (untested)"
        return {"adcs": "AD CS", "localca": "Lab test CA", "opensslca": "OpenSSL CA (tiered levels)", "vault-pki": "Vault PKI (untested)", "aws-pca": "AWS Private CA (untested)",
                "ejbca": "EJBCA (untested)", "keyfactor": "Keyfactor Command (untested)", "digicert": "DigiCert CertCentral (untested)",
                "sectigo": "Sectigo SCM (untested)", "venafi-tpp": "Venafi TPP (untested)"}.get(c["issuer_kind"], c["issuer_kind"])

    from .fips_guidance import guidance as fips_guidance, is_fips

    from .fips_guidance import MODES, crypto_mode, import_formats, is_fips_mode

    def _mode(ident, settings):
        m, src = crypto_mode(ident, settings)
        return {"fips": is_fips_mode(m), "mode": m, "mode_label": MODES[m], "mode_source": src}

    def device_rows():
        out = []
        for d in db.q("SELECT * FROM devices ORDER BY name"):
            inv = db.q("SELECT * FROM device_inventory WHERE device_id=?", (d["id"],), one=True)
            rows = json.loads(inv["rows"]) if inv else []
            leafs = [r for r in rows if not r.get("ca")]
            soon = [r for r in leafs if r.get("not_after") and (days_left(r["not_after"]) or 999) < 30]
            out.append({**d, "inv": inv, "ncerts": len(rows), "nleaf": len(leafs), "soon": len(soon),
                        "identity": json.loads(inv["identity"]) if inv and inv["identity"] else {},
                        "cap": REGISTRY[d["kind"]].cap, "settings_d": json.loads(d["settings"]),
                        **_mode(json.loads(inv["identity"]) if inv and inv["identity"] else {}, json.loads(d["settings"])),
                        "fips_notes": fips_guidance(d["kind"]),
                        "targets": db.q("SELECT t.*, c.name cert_name FROM targets t JOIN certificates c ON c.id=t.cert_id WHERE t.device_id=?", (d["id"],))})
        return out

    # ---------- pages ----------
    # organized GUI (dashboard, inventory, wizards, reports): registered first so /devices/new and /certs/new win over {id}
    def bg(fn, *a, **k):
        threading.Thread(target=lambda: _safe(fn, *a, **k), daemon=True).start()

    def _safe(fn, *a, **k):
        try:
            fn(*a, **k)
        except Exception as e:
            print(f"ACR background job failed: {type(e).__name__}: {e}")

    from . import web_ui
    web_ui.register(app, svc, page, user, csrf_ok, guard, cert_rows, device_rows, issuer_label, bg)
    from . import web_settings
    web_settings.register(app, svc, page, user, csrf_ok, guard)
    web_settings.register_domains(app, svc, page, user, csrf_ok, guard)
    from . import web_webcert
    web_webcert.register(app, svc, page, user, csrf_ok, guard)  # Settings > Web certificate (ACR's own HTTPS certificate)
    TEMPLATES.env.globals["settings_sections"] = web_settings.SECTIONS  # Settings section bar on pages registered elsewhere (Integrations)
    from . import web_conn
    web_conn.register(app, svc, page, user, csrf_ok, guard)

    @app.get("/certs/{cid}", response_class=HTMLResponse)
    def cert_page(request: Request, cid: int, u=Depends(user)):
        c = next((r for r in cert_rows() if r["id"] == cid), None)
        if not c:
            raise HTTPException(404, "no such certificate")
        versions = db.q("SELECT id,serial,sha256,not_before,not_after,renew_at,issued FROM cert_versions WHERE cert_id=? ORDER BY id DESC", (cid,))
        runs = db.q("SELECT * FROM runs WHERE cert_id=? ORDER BY id DESC LIMIT 20", (cid,))
        for r in runs:
            r["steps_l"] = json.loads(r["steps"])
        # where else this certificate's fingerprint shows up in device inventories
        fps = {v["sha256"] for v in versions}
        seen = []
        for d in db.q("SELECT d.id, d.name, i.rows FROM devices d JOIN device_inventory i ON i.device_id=d.id"):
            for r in json.loads(d["rows"]):
                if r.get("sha256") in fps:
                    seen.append({"device": d["name"], "device_id": d["id"], "object": r["name"], "used_by": r.get("used_by", [])})
        from . import inventory as _inv
        custs = sorted({_inv.customer_of(r["customer"]) for r in db.q("SELECT customer FROM devices UNION SELECT customer FROM certificates")}, key=str.lower)
        from . import inventory as _inv2
        return page(request, "cert.html", c=c, versions=versions, runs=runs, seen=seen, customers=custs,
                    c_scope=_inv2.names_scope([c["common_name"], *(c.get("sans_list") or [])]),
                    devices=db.q("SELECT id,name,kind FROM devices ORDER BY name"), crumbs=[("Certificates", "/certs"), (c["name"], None)])

    @app.get("/devices/{did}", response_class=HTMLResponse)
    def device_page(request: Request, did: int, u=Depends(user)):
        d = next((r for r in device_rows() if r["id"] == did), None)
        if not d:
            raise HTTPException(404, "no such device")
        rows = json.loads(d["inv"]["rows"]) if d["inv"] else []
        rows.sort(key=lambda r: (r.get("ca", False), r.get("not_after") or "9999"))
        from . import inventory as _inv
        custs = sorted({_inv.customer_of(r["customer"]) for r in db.q("SELECT customer FROM devices UNION SELECT customer FROM certificates")}, key=str.lower)
        v = _inv.vendor(d["kind"], d["cap"].label)
        org = {"customer": _inv.customer_of(d.get("customer")), "type": _inv.device_type(d["kind"], d.get("device_type")),
               "auto_type": v.device_type, "manufacturer": v.manufacturer, "mono": v.mono, "color": v.color}
        crumbs = [("Devices", "/devices"), (org["customer"], "/devices?customer=" + quote(org["customer"])),
                  (org["type"], "/devices?" + urlencode({"customer": org["customer"], "type": org["type"]})),
                  (org["manufacturer"], "/devices?" + urlencode({"customer": org["customer"], "type": org["type"], "vendor": org["manufacturer"]})),
                  (d["name"], None)]
        from . import connections as _conn, guides as _guides
        cj = _conn.as_json(d["kind"], d["cap"].creds)
        raw = db.q("SELECT creds_enc FROM devices WHERE id=?", (did,), one=True)["creds_enc"]
        saved = set(svc.vault.open_json(raw)) if raw else set()  # key names only; values never reach the template
        return page(request, "device.html", d=d, rows=rows, org=org, formats=import_formats(d["kind"], d["mode"]), customers=custs, types=_inv.DEVICE_TYPES, crumbs=crumbs,
                    conn=cj, saved=saved, conn_guide=_guides.guide(cj["guide"], "device"), cred_labels=_inv.CRED_LABELS)

    @app.get("/about", response_class=HTMLResponse)
    def about(request: Request, u=Depends(user)):
        from . import toolupdate as _tu
        # pre-ticked on a pre-release install (it already follows pre-releases)
        return page(request, "about.html", crumbs=[("About & updates", None)], upd=None, upd_pre=_tu.include_pre(_upd.spec()), **_about_ctx(), **_install_ctx())

    # ---------- "Check for updates" (admins; only when clicked: no background check, no telemetry) ----------
    def _about_ctx():
        from .cryptopolicy import APPROVED_KEYS, CABF_SCHEDULE, EXCEPTION_KEYS, TLS12_CIPHERS  # gitleaks:allow (import names, not a secret)
        return dict(kinds=kinds_for_ui(), fips=app.state.fips, selftest=app.state.selftest,
                    policy={"key_types": APPROVED_KEYS, "exception": EXCEPTION_KEYS, "ciphers": TLS12_CIPHERS.split(":"), "cabf": CABF_SCHEDULE})

    # ---------- GUI "Install" (admins): writes one request file for the root install helper (app/install_helper.py) ----------
    def _ingest_helper_events():
        """Copy the root helper's events (start / success / failure / rollback ...) into the hash-chained audit log."""
        from . import install_helper as _ih
        h = _ih.find_instance(cfg.data_dir)
        if not h:
            return None
        key = f"update_helper_last_event:{h.get('instance', '')}"
        row = db.q("SELECT v FROM settings_kv WHERE k=?", (key,), one=True)
        last = int(row["v"]) if row and str(row["v"]).isdigit() else 0
        evs = _ih.read_events(h["state_dir"], last)
        for e in evs[:500]:
            detail = {k: v for k, v in e.items() if k not in ("id", "event")}
            audit.record(db, "acr-update-helper", f"update.install.{str(e.get('event', ''))[:20]}", str(e.get("version") or ""), detail)
            last = e["id"]
        if evs:
            db.ex("INSERT INTO settings_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(last)))
        return h

    def _install_ctx(err=None, note=None):
        from . import install_helper as _ih
        try:
            h = _ingest_helper_events()
        except Exception:  # never break the About page over the history copy
            h = _ih.find_instance(cfg.data_dir)
        kind = (h or {}).get("kind") or _upd.detect_kind()
        supported = kind in ("deb", "rpm", "source", "checkout")
        ready = _ih.ready_download(cfg.data_dir, version.VERSION, kind) if supported else None
        st = _ih.read_status(h["state_dir"]) if h else {}
        pend = _ih.read_pending(cfg.data_dir)
        import datetime as _dt
        soon = (_dt.datetime.now() + _dt.timedelta(hours=1)).replace(second=0, microsecond=0)
        return {"inst": {"enabled": bool(h and h.get("enabled")), "kind": kind, "supported": supported, "ready": ready,
                         "pending": pend, "pending_local": _ih.fmt_local(pend["at"]) if pend else "",
                         "pending_due": bool(pend and pend["at"] <= time.time() + 5),
                         "retry_warn": bool(ready and st.get("last") and st["last"].get("version") == ready.get("version")
                                            and st["last"].get("status") != "updated"),
                         "state": st.get("state", "idle"), "last": st.get("last"),
                         "last_local": _ih.fmt_local(st["last"]["finished"]) if st.get("last") else "",
                         "zone": _ih.local_zone(), "ack": _ih.ACK_TEXT, "default_at": soon.strftime("%Y-%m-%dT%H:%M"),
                         "min_at": _dt.datetime.now().strftime("%Y-%m-%dT%H:%M"),
                         "cli": f"sudo acr update --version {ready['version']}" if ready else "sudo acr update",
                         "enable_cmd": "sudo acr update --enable-gui-install" if kind != "source" or os.path.exists("/usr/local/bin/acr")
                         else f"cd {Path(__file__).resolve().parent.parent} && sudo .venv/bin/python -m app.cli update --enable-gui-install",
                         "err": err, "note": note}}

    @app.post("/about/install", response_class=HTMLResponse)
    def about_install(request: Request, csrf: str = Form(""), action: str = Form("install"), ack: str = Form(""),
                      when: str = Form("now"), at: str = Form(""), version_: str = Form("", alias="version"), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "settings")
        from . import install_helper as _ih
        from . import toolupdate as _tu
        h = _ih.find_instance(cfg.data_dir)

        def back(err=None, note=None, code=200):
            r = page(request, "about.html", crumbs=[("About & updates", None)], upd=None, upd_pre=_tu.include_pre(_upd.spec()),
                     **_about_ctx(), **_install_ctx(err, note))
            r.status_code = code
            return r
        if action == "cancel":
            p = _ih.read_pending(cfg.data_dir)
            if _ih.cancel_request(cfg.data_dir):
                audit.record(db, u, "update.install.cancel", (p or {}).get("version", ""), {"at": (p or {}).get("at")})
                return back(note="Scheduled install cancelled.")
            return back(err="Nothing to cancel (it may already be running).", code=409)
        if not h or not h.get("enabled"):
            return back(err="The GUI install helper is not enabled on this server. Use the command shown, or enable it once.", code=409)
        if ack != "yes":
            return back(err="Tick the acknowledgement first.", code=400)
        ctx = _install_ctx()["inst"]
        ready = ctx["ready"]
        if not ready or not ready.get("ok") or ready["version"] != version_:
            return back(err="No verified download of that version: click Download and verify first.", code=409)
        if not ready.get("rollback_ok"):
            return back(err=f"No verified copy of the installed {version.VERSION} for rollback, so the button cannot install. "
                            f"Use: {ctx['cli']}", code=409)
        if ctx["state"] == "running":
            return back(err="An install is already running.", code=409)
        now = int(time.time())
        if when == "later":
            try:
                ts = int(time.mktime(time.strptime(at.strip(), "%Y-%m-%dT%H:%M")))
            except (ValueError, OverflowError):
                return back(err="Pick a date and time for the scheduled install.", code=400)
            if ts < now + 60:
                return back(err="Pick a time at least a minute from now (or choose Install now).", code=400)
            if ts > now + 365 * 86400:
                return back(err="Pick a time within the next year.", code=400)
        else:
            ts = now
        try:
            _ih.write_request(cfg.data_dir, version_, ts)
        except _ih.HelperError as e:
            return back(err=str(e), code=409)
        if when == "later":
            audit.record(db, u, "update.install.schedule", version_, {"at": ts, "at_local": _ih.fmt_local(ts), "acknowledged": True})
            return back(note=f"Install of {version_} scheduled for {_ih.fmt_local(ts)}. You can cancel it until it starts.")
        audit.record(db, u, "update.install.request", version_, {"at": ts, "acknowledged": True})
        return back(note=f"Installing {version_} now. ACR restarts in a moment; reload this page in a minute to see the result.")

    try:
        _ingest_helper_events()  # after a GUI install restarted ACR: the helper's result lands in the audit log right away
    except Exception:
        pass

    @app.post("/about/updates", response_class=HTMLResponse)
    async def about_updates(request: Request, csrf: str = Form(""), pre: str = Form(""), action: str = Form("check"), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "settings")
        from fastapi.concurrency import run_in_threadpool
        from . import toolupdate as _tu
        if action == "download":
            r = await run_in_threadpool(lambda: _upd.gui_download(cfg, pre=bool(pre)))
        else:
            r = await run_in_threadpool(lambda: _upd.gui_check(pre=bool(pre)))
        audit.record(db, u, "update.check" if action != "download" else "update.download", "",
                     {"status": r.get("status"), "latest": (r.get("latest") or {}).get("version")})
        return page(request, "about.html", upd=r, upd_html=_tu.render_html(r), upd_pre=bool(pre), **_about_ctx(), **_install_ctx())

    # ---------- actions (forms) ----------
    @app.post("/certs/{cid}/issue")
    def issue_now(request: Request, cid: int, csrf: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "renew_now", cert_team(cid))
        bg(svc.issue, cid, actor=u)
        return RedirectResponse(f"/certs/{cid}?msg=issuing", 303)

    @app.post("/targets/{tid}/deploy")
    def deploy_now(request: Request, tid: int, csrf: str = Form(""), mode: str = Form("dry"), u=Depends(user)):
        csrf_ok(request, csrf)
        t = db.q("SELECT cert_id FROM targets WHERE id=?", (tid,), one=True)
        p = guard(u, "deploy", svc.teams_for_targets([tid]))
        if mode == "live" and svc.needs_approval(p, "deploy"):
            r = svc.request(p, "deploy", {"target": tid}, svc.teams_for_targets([tid]))
            return RedirectResponse(f"/approvals?msg=request+{r['approval']}+waits+for+approval", 303)
        bg(svc.deploy, tid, dry_run=(mode != "live"), actor=u)
        return RedirectResponse(f"/certs/{t['cert_id']}?msg=deploying", 303)

    @app.post("/targets/{tid}/mode")
    def target_mode(request: Request, tid: int, csrf: str = Form(""), live: str = Form("0"), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit", svc.teams_for_targets([tid]))
        db.ex("UPDATE targets SET dry_run=? WHERE id=?", (0 if live == "1" else 1, tid))
        t = db.q("SELECT cert_id FROM targets WHERE id=?", (tid,), one=True)
        audit.record(db, u, "target.mode", str(tid), {"automatic_deploy": live == "1"})
        return RedirectResponse(f"/certs/{t['cert_id']}", 303)

    @app.post("/devices/{did}/inventory")
    def inv_now(request: Request, did: int, csrf: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        bg(svc.inventory, did, actor=u)
        return RedirectResponse(f"/devices/{did}?msg=reading", 303)

    @app.post("/devices")
    async def add_device(request: Request, csrf: str = Form(""), name: str = Form(...), kind: str = Form(...), host: str = Form(...),
                         port: str = Form(""), settings: str = Form("{}"), username: str = Form(""), password: str = Form(""),
                         api_key: str = Form(""), customer: str = Form(""), device_type: str = Form(""), binding_type: str = Form(""),
                         binding_name: str = Form(""), u=Depends(user)):
        fd = await request.form()
        extra = {k[5:]: v.strip() for k, v in fd.items() if k.startswith("cred_") and isinstance(v, str) and v.strip()}
        csrf_ok(request, csrf)
        guard(u, "edit")
        from . import connections as _conn, web_conn as _wc
        creds = {k: v for k, v in {"username": username, "password": password, "api_key": api_key}.items() if v}
        allowed = _conn.allowed_creds(kind, REGISTRY[kind].cap.creds) if kind in REGISTRY else set()
        creds.update({k: v for k, v in extra.items() if k in allowed})  # wizard: other credential fields the adapter asks for
        if fd.get("token_handle"):  # "Retrieve API token" in the wizard: the key never went to the browser
            tok = _wc.take_token(str(fd.get("token_handle")), u)
            if tok:
                creds["api_key"] = tok
                if fd.get("keep_password") != "1":
                    creds.pop("password", None); creds.pop("ssh_password", None)
        try:
            s = json.loads(settings or "{}")
        except json.JSONDecodeError:
            raise HTTPException(400, "Settings must be JSON, for example {\"template\": \"TPL-LAB\"}")
        if binding_type.strip():  # wizard "where does the certificate go": used for every certificate later added to this device
            s["default_binding"] = {"type": binding_type.strip(), **({"name": binding_name.strip()} if binding_name.strip() else {})}
        if db.q("SELECT 1 FROM devices WHERE name=?", (name.strip(),), one=True):
            raise HTTPException(400, f"A device named {name.strip()} already exists. Pick another name.")
        try:
            did = svc.add_device(name.strip(), kind, host.strip(), int(port) if port.strip() else None, s, creds or None, actor=u)
        except (ValueError, KeyError) as e:
            raise HTTPException(400, str(e))
        from . import inventory as _inv
        dt = device_type.strip()[:60] or None
        db.ex("UPDATE devices SET customer=?, device_type=? WHERE id=?",
              (_inv.customer_of(customer)[:120], None if dt == _inv.device_type(kind) else dt, did))
        return RedirectResponse(f"/devices/{did}?msg=added", 303)

    @app.post("/certs")
    def add_cert(request: Request, csrf: str = Form(""), name: str = Form(...), issuer: str = Form(...), common_name: str = Form(...),
                 sans: str = Form(""), key_type: str = Form("ec256"), profile: str = Form(""), key_exception: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        try:
            cid = svc.add_cert(name, issuer, common_name.strip(), [s.strip() for s in sans.replace(",", " ").split() if s.strip()], key_type,
                               profile, actor=u, key_exception=key_exception.strip() or None)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return RedirectResponse(f"/certs/{cid}", 303)

    @app.post("/certs/{cid}/targets")
    def add_target(request: Request, cid: int, csrf: str = Form(""), device: str = Form(...), binding: str = Form("{}"), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        try:
            b = json.loads(binding or "{}")
        except json.JSONDecodeError:
            raise HTTPException(400, "Binding must be JSON")
        svc.add_target(cid, int(device), b, dry_run=True, actor=u)
        return RedirectResponse(f"/certs/{cid}", 303)

    # ---------- JSON API ----------
    @app.get("/healthz")
    def healthz():
        from . import ha
        return {"ok": True, "role": ha.role(), "version": version.VERSION}

    @app.get("/metrics")
    def metrics_ep(request: Request):
        from fastapi.responses import PlainTextResponse
        from . import metrics
        tok = os.environ.get("ACR_METRICS_TOKEN", "")
        auth = request.headers.get("authorization", "")
        ok = (tok and hmac.compare_digest(auth, "Bearer " + tok)) or (auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], api_token)) \
            or request.session.get("user") or os.environ.get("ACR_METRICS_PUBLIC", "").lower() in ("1", "true", "yes") \
            or request.app.state.monitor_metrics_authorized(request)  # optional monitoring API: scoped read:metrics token or allowlisted address
        if not ok:
            raise HTTPException(401, "metrics need a bearer token (ACR_METRICS_TOKEN, the API token or a monitoring API token)")
        return request.app.state.monitor_metrics_response(request)  # Prometheus text, or OpenMetrics when asked

    @app.get("/api/version")
    def api_version():
        return version.info()

    @app.get("/api/certs")
    def api_certs(u=Depends(user)):
        out = []
        for c in cert_rows():
            v = c["v"] or {}
            out.append({"id": c["id"], "name": c["name"], "common_name": c["common_name"], "sans": c["sans_list"], "issuer": c["issuer_label"],
                        "customer": c.get("customer") or "Default", "key_type": c["key_type"],
                        "issued": v.get("issued"), "first_issued": c["first_issued"], "not_after": v.get("not_after"), "renew_at": v.get("renew_at"),
                        "serial": v.get("serial"), "sha256": v.get("sha256"),
                        "installed_on": [{"device": t["device_name"], "status": t["last_status"], "object": t["deployed_object"],
                                          "binding": json.loads(t["binding"])} for t in c["targets"]]})
        return out

    @app.get("/api/devices")
    def api_devices(u=Depends(user)):
        from . import inventory as _inv
        return [{"id": d["id"], "name": d["name"], "kind": d["kind"], "host": d["host"], "identity": d["identity"],
                 "customer": _inv.customer_of(d.get("customer")), "device_type": _inv.device_type(d["kind"], d.get("device_type")),
                 "manufacturer": _inv.vendor(d["kind"]).manufacturer, "crypto_mode": d["mode"],
                 "certificates": d["ncerts"], "expiring_30d": d["soon"], "inventory_ts": d["inv"] and d["inv"]["ts"]} for d in device_rows()]

    @app.get("/api/devices/{did}/certificates")
    def api_device_certs(did: int, u=Depends(user)):
        inv = db.q("SELECT * FROM device_inventory WHERE device_id=?", (did,), one=True)
        return {"ts": inv and inv["ts"], "error": inv and inv["error"], "certificates": json.loads(inv["rows"]) if inv else []}

    @app.get("/api/audit/verify")
    def api_audit(u=Depends(user)):
        return audit.verify(db)

    from . import web_sched
    web_sched.register(app, svc, page, user, csrf_ok)
    from . import web_export
    web_export.register(app, svc, page, user, csrf_ok)
    from . import monitor_api, web_integrations  # optional integrations: SMTP reports, revocation checks, monitoring API (docs/integrations/)
    monitor_api.register(app, svc)
    web_integrations.register(app, svc, page, user, csrf_ok, guard)

    # ---------- scheduler ----------
    if (cfg.scheduler_enabled if start_scheduler is None else start_scheduler):
        def loop():
            from . import backup as _bk, ha, metrics
            time.sleep(30)
            last_bk = 0.0
            while True:
                if not ha.scheduler_allowed():
                    time.sleep(cfg.scheduler_interval_s); continue  # standby: never issue or deploy
                metrics.STATE["scheduler_last_run"] = time.time()
                try:
                    r = svc.run_once()
                    if r["issued"] or r["deployed"] or r["errors"]:
                        print("ACR scheduler:", json.dumps(r)[:2000])
                    if not r["errors"]:
                        metrics.STATE["scheduler_last_ok"] = time.time()
                except Exception as e:
                    print(f"ACR scheduler error: {e}")
                from . import integ_sched
                integ_sched.tick(svc)  # revocation check + due email reports; never raises
                rec, bdir = os.environ.get("ACR_BACKUP_RECIPIENT", ""), os.environ.get("ACR_BACKUP_DIR", "")
                if rec and bdir and time.time() - last_bk > int(os.environ.get("ACR_BACKUP_INTERVAL", "86400")):
                    try:
                        _bk.backup(cfg, open(rec).read() if os.path.exists(rec) else rec, bdir, int(os.environ.get("ACR_BACKUP_KEEP", "14")))
                        last_bk = time.time()
                    except Exception as e:
                        print(f"ACR backup error: {e}")
                time.sleep(cfg.scheduler_interval_s)
        threading.Thread(target=loop, daemon=True, name="acr-scheduler").start()
    return app
