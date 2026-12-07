"""Organized GUI: dashboard, inventory tree + filters, guided wizards, expiring report, small help pages.

Every write goes through the same RBAC guard, CSRF check and audit log as the classic forms. The JSON API only gains fields.
"""
import json
from urllib.parse import urlencode
import re
import threading
from pathlib import Path

from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import audit, inventory as inv, levels
from .adapters import REGISTRY, kinds_for_ui, get as get_adapter
from .util import now_iso

DOCS = Path(__file__).resolve().parent.parent / "docs"
HELP_DOCS = {"guide": "GUI-GUIDE.md", "vendor-setup": "VENDOR-API-SETUP.md", "adapters": "ADAPTERS.md", "letsencrypt": "SETUP-LETSENCRYPT.md", "adcs": "ADCS.md",
             "levels": "ENCRYPTION-LEVELS.md", "scheduling": "SCHEDULING.md", "rbac": "RBAC.md"}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def md_to_html(md: str) -> str:
    """Tiny, escaped Markdown subset for the built-in help pages (headings, lists, code, links as text). Offline."""
    import html
    out, code, para = [], False, []

    def inline(s):
        s = html.escape(s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
        return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 <span class='muted small'>(\2)</span>", s)

    def flush():
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para.clear()
    for line in md.splitlines():
        if line.startswith("```"):
            flush()
            out.append("</pre>" if code else "<pre>")
            code = not code
            continue
        if code:
            out.append(html.escape(line))
            continue
        h = re.match(r"^(#{1,4})\s+(.*)", line)
        if h:
            flush()
            n = len(h.group(1)) + 1
            out.append(f"<h{n} id='{_slug(h.group(2))}'>{inline(h.group(2))}</h{n}>")
        elif re.match(r"^\s*([-*]|\d+\.)\s+", line):
            flush()
            out.append("<li>" + inline(re.sub(r"^\s*([-*]|\d+\.)\s+", "", line)) + "</li>")
        elif line.startswith("|"):
            flush()
            out.append("<div class='mono small'>" + inline(line) + "</div>")
        elif not line.strip():
            flush()
        else:
            para.append(line.strip())
    flush()
    return "\n".join(out)


def register(app, svc, page, user, csrf_ok, guard, cert_rows, device_rows, issuer_label, bg):
    db, cfg = svc.db, svc.cfg

    def data(soon=inv.SOON_DAYS):
        return inv.collect(db, svc.latest_version, issuer_label, soon)

    def soon_days():
        try:
            return int(svc.setting("soon_days", str(inv.SOON_DAYS)))
        except (TypeError, ValueError):
            return inv.SOON_DAYS

    def customers():
        rows = db.q("SELECT customer FROM devices UNION SELECT customer FROM certificates")
        return sorted({inv.customer_of(r["customer"]) for r in rows} | {inv.DEFAULT_CUSTOMER}, key=str.lower)

    def help_url(kind):
        v = inv.vendor(kind)
        if v.help:
            return f"/help/vendor-setup#{v.help}"
        cap = REGISTRY[kind].cap if kind in REGISTRY else None
        return "/help/adapters#" + _slug(f"{cap.label} ({kind})" if cap else kind)

    # ---------- dashboard ----------
    def checklist():
        n_iss = db.q("SELECT COUNT(*) n FROM issuers", one=True)["n"]
        n_dev = db.q("SELECT COUNT(*) n FROM devices", one=True)["n"]
        n_cert = db.q("SELECT COUNT(*) n FROM certificates", one=True)["n"]
        n_tgt = db.q("SELECT COUNT(*) n FROM targets", one=True)["n"]
        n_dry = db.q("SELECT COUNT(*) n FROM runs WHERE kind='deploy'", one=True)["n"]
        n_live = db.q("SELECT COUNT(*) n FROM targets WHERE dry_run=0", one=True)["n"]
        steps = [
            ("Connect a certificate issuer", "Tell ACR where certificates come from: Let's Encrypt or your company CA.", n_iss > 0, "/help/letsencrypt", "Show me how"),
            ("Add your first device", "Pick the manufacturer, type the address and login, then test the connection.", n_dev > 0, "/devices/new", "Add a device"),
            ("Add a certificate", "Choose the devices, the issuer and a strength level. Safe mode stays on.", n_cert > 0 and n_tgt > 0, "/certs/new", "Add a certificate"),
            ("Run a safe test", "Open the certificate and press Dry run. Nothing on the device changes.", n_dry > 0, "/certs", "Open certificates"),
            ("Turn on automatic install", "When the safe test looks right, let ACR install renewals by itself.", n_live > 0, "/certs", "Open certificates"),
        ]
        return [{"title": t, "text": x, "done": d, "href": h, "cta": c} for t, x, d, h, c in steps]

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, u=Depends(user)):
        sd = soon_days()
        devices, items = data(sd)
        recent = db.q("SELECT r.*, c.name cert_name FROM runs r LEFT JOIN certificates c ON c.id=r.cert_id ORDER BY r.id DESC LIMIT 8")
        upcoming = sorted([c for c in cert_rows() if c["v"]], key=lambda c: c["v"]["renew_at"] or "9999")[:8]
        steps = checklist()
        show_steps = svc.setting("getting_started", "show") != "hidden" and not all(s["done"] for s in steps)
        from . import webcert as _wc
        nudge = None
        pr = svc.principal(request.session.get("user")) if request.session.get("user") else None
        if pr and svc.can(pr, "settings"):
            nudge = _wc.nudge(svc)  # install-time self-signed web certificate + a source/DNS account exists: suggest replacing it
        return page(request, "home.html", counts=inv.summary(items), status=inv.STATUS, soon=sd, devices=devices,
                    upcoming=upcoming, recent=recent, steps=steps, show_steps=show_steps, webcert_nudge=nudge,
                    certs=cert_rows(), crumbs=[("Home", None)])

    @app.post("/getting-started")
    def getting_started(request: Request, csrf: str = Form(""), show: str = Form("hidden"), u=Depends(user)):
        csrf_ok(request, csrf)
        svc.set_setting("getting_started", "show" if show == "show" else "hidden", actor=u)
        return RedirectResponse("/", 303)

    # ---------- inventory ----------
    @app.get("/devices", response_class=HTMLResponse)
    def devices_page(request: Request, u=Depends(user)):
        f = inv.parse_filters(request.query_params)
        devices, items = data(soon_days())
        shown = [d for d in devices if inv.device_matches(d, f)]
        rows = {d["id"]: d for d in device_rows()}
        crumbs = [("Devices", "/devices" if (f["customer"] or f["type"] or f["vendor"]) else None)]
        path = [(k, f[k]) for k in ("customer", "type", "vendor") if f[k]]
        for i, (k, val) in enumerate(path):
            keep = {kk: (f[kk] if any(kk == p[0] for p in path[:i + 1]) else "") for kk in ("customer", "type", "vendor")}
            crumbs.append((val, None if i == len(path) - 1 else "/devices" + inv.qs({**f, **keep})))
        return page(request, "inventory.html", f=f, devices=shown, all_count=len(devices), tree=inv.tree(devices), facets=inv.facets(devices),
                    status=inv.STATUS, rows=rows, qs=inv.qs, kinds=kinds_for_ui(), customers=customers(), crumbs=crumbs, types=inv.DEVICE_TYPES)

    @app.get("/devices/new", response_class=HTMLResponse)
    def device_wizard(request: Request, u=Depends(user)):
        from . import connections as _conn, guides as _guides
        groups, conn_map = {}, {}
        for k, c in REGISTRY.items():
            if k == "acr-self":
                continue  # built in: ACR's own web certificate is set up under Settings > Web certificate
            v = inv.vendor(k, c.cap.label)
            conn_map[k] = _conn.as_json(k, c.cap.creds)
            groups.setdefault(v.device_type, []).append({"kind": k, "label": c.cap.label, "v": v, "status": c.cap.status,
                                                          "creds": sorted(_conn.allowed_creds(k, c.cap.creds)), "bindings": c.cap.bindings, "help": help_url(k)})
        wizard_guides = {g: _guides.guide(g, "device") for g in sorted({m["guide"] for m in conn_map.values() if m["guide"]}) if _guides.guide(g, "device")}
        order = {t: i for i, t in enumerate(inv.DEVICE_TYPES)}
        for g in groups.values():
            g.sort(key=lambda x: (x["status"] != "live-verified", x["v"].manufacturer.lower(), x["label"]))
        return page(request, "device_wizard.html", groups=sorted(groups.items(), key=lambda kv: order.get(kv[0], 99)),
                    customers=customers(), binding_help=inv.BINDING_HELP, types=inv.DEVICE_TYPES, g=inv.GLOSSARY,
                    cred_labels=inv.CRED_LABELS, settings_hints=inv.SETTINGS_HINTS, conn_map=conn_map, wizard_guides=wizard_guides,
                    crumbs=[("Devices", "/devices"), ("Add a device", None)])

    @app.post("/devices/test")
    async def device_test(request: Request, csrf: str = Form(""), kind: str = Form(...), host: str = Form(...), port: str = Form(""),
                          username: str = Form(""), password: str = Form(""), api_key: str = Form(""), settings: str = Form("{}"), u=Depends(user)):
        """Test connection before saving: log in and read identity only (adapter preflight). Nothing is stored or changed."""
        csrf_ok(request, csrf)
        guard(u, "edit")
        try:
            cls = get_adapter(kind)
            s = json.loads(settings or "{}")
            p = int(port) if port.strip() else None
        except (ValueError, json.JSONDecodeError) as e:
            return JSONResponse({"ok": False, "message": "Some details are not in the right format.", "detail": str(e)[:300]})
        creds = {k: v for k, v in {"username": username, "password": password, "api_key": api_key}.items() if v}
        form = await request.form()
        from . import connections as _conn, web_conn as _wc
        creds.update({k[5:]: v.strip() for k, v in form.items() if k.startswith("cred_") and isinstance(v, str) and v.strip()
                      and k[5:] in _conn.allowed_creds(kind, cls.cap.creds)})
        if not creds.get("api_key") and form.get("token_handle"):
            tok = _wc.peek_token(str(form.get("token_handle")), u)
            if tok:
                creds["api_key"] = tok
        res, log = {}, []

        def run():
            try:
                res["ident"] = cls(host.strip(), p, creds, s, False, log.append).preflight()
            except Exception as e:  # adapter errors, sockets, TLS
                res["error"] = f"{type(e).__name__}: {e}"
        t = threading.Thread(target=run, daemon=True)
        t.start()
        from fastapi.concurrency import run_in_threadpool
        await run_in_threadpool(t.join, 30)
        audit.record(db, u, "device.test", host.strip()[:120], {"kind": kind, "ok": "ident" in res})
        if "ident" in res:
            ident = res["ident"] or {}
            name = " ".join(str(ident.get(k)) for k in ("hostname", "model", "version") if ident.get(k))
            return JSONResponse({"ok": True, "message": f"Connected! ACR could log in{(' and found ' + name) if name else ''}.", "identity": ident})
        err = res.get("error") or "TimeoutError: no answer after 30 seconds"
        from .reports import redact
        return JSONResponse({"ok": False, "message": inv.friendly_error(err), "detail": redact(err)[:400]})

    @app.post("/devices/{did}/organize")
    def device_organize(request: Request, did: int, csrf: str = Form(""), customer: str = Form(""), device_type: str = Form(""),
                        crypto_mode: str = Form("keep"), u=Depends(user)):
        csrf_ok(request, csrf)
        d = svc._device(did)
        guard(u, "edit", {d.get("team")})
        cust = inv.customer_of(customer)[:120]
        dt = device_type.strip()[:60] or None
        if dt == inv.device_type(d["kind"]):
            dt = None  # same as the automatic type: keep following the adapter
        db.ex("UPDATE devices SET customer=?, device_type=? WHERE id=?", (cust, dt, did))
        audit.record(db, u, "device.organize", d["name"], {"customer": cust, "device_type": dt or "(automatic)"})
        if crypto_mode in ("auto", "fips-cc", "fips", "normal"):
            # manual crypto-mode override; fips_cc follows it so the adapters' import rules match what the GUI shows
            svc.set_device_settings(did, {"crypto_mode": None, "fips_cc": None} if crypto_mode == "auto" else
                                    {"crypto_mode": crypto_mode, "fips_cc": crypto_mode != "normal"}, actor=u)
        return RedirectResponse(f"/devices/{did}?msg=saved", 303)

    @app.post("/certs/{cid}/organize")
    def cert_organize(request: Request, cid: int, csrf: str = Form(""), customer: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        c = svc._cert(cid)
        guard(u, "edit", {c.get("team")})
        cust = inv.customer_of(customer)[:120]
        db.ex("UPDATE certificates SET customer=? WHERE id=?", (cust, cid))
        audit.record(db, u, "cert.organize", c["name"], {"customer": cust})
        return RedirectResponse(f"/certs/{cid}?msg=saved", 303)

    # ---------- certificates ----------
    def cert_list(f):
        _, items = data(soon_days())
        by_cert = {}
        for it in items:
            if it["source"] == "managed":
                by_cert.setdefault(it["cert_id"], []).append(it)
        rows = []
        for c in cert_rows():
            its = by_cert.get(c["id"], [])
            if any(f[k] for k in ("customer", "type", "vendor", "status", "within", "q", "mode")) and not any(inv.item_matches(i, {**f, "source": "", "scope": ""}) for i in its):
                continue
            st = next((s for s in inv.STATUS_ORDER if s in {i["status"] for i in its}), "healthy")
            sc, why = inv.names_scope([c.get("common_name")] + list(c.get("sans") if isinstance(c.get("sans"), list) else json.loads(c.get("sans") or "[]")))
            if f.get("scope") and sc != f["scope"]:
                continue
            rows.append({**c, "status": st, "customer": inv.customer_of(c.get("customer")), "scope": sc, "scope_why": why})
        return rows

    @app.get("/certs", response_class=HTMLResponse)
    def certs_page(request: Request, u=Depends(user)):
        f = inv.parse_filters(request.query_params)
        rows = cert_list(f)
        devs, _ = data()
        return page(request, "certs.html", certs=rows, f=f, status=inv.STATUS, facets=inv.facets(devs), customers=customers(), qs=inv.qs,
                    crumbs=[("Certificates", None)])

    # ---------- audit log (filterable; the export uses the same filters) ----------
    def audit_query(params, limit):
        where, args = [], []
        for k in ("actor", "action"):
            if params.get(k):
                where.append(f"{k}=?"); args.append(params.get(k))
        if params.get("q"):
            where.append("(subject LIKE ? OR action LIKE ? OR actor LIKE ?)"); args += [f"%{params.get('q')}%"] * 3
        sql = "SELECT id, ts, actor, action, subject, detail FROM audit" + (" WHERE " + " AND ".join(where) if where else "")
        return db.q(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, u=Depends(user)):
        qp = request.query_params
        af = {k: qp.get(k, "") for k in ("q", "actor", "action")}
        actions = [r["action"] for r in db.q("SELECT DISTINCT action FROM audit ORDER BY action")]
        actors = [r["actor"] for r in db.q("SELECT DISTINCT actor FROM audit ORDER BY actor")]
        return page(request, "audit.html", crumbs=[("Advanced", None), ("Audit log", None)], rows=audit_query(qp, 300), chain=audit.verify(db),
                    af=af, actions=actions, actors=actors, aqs=urlencode({k: v for k, v in af.items() if v}))

    # ---------- exports: CSV and Excel for every list, same filters as the page, never secrets ----------
    @app.get("/export/{name}.{fmt}")
    def export_list(request: Request, name: str, fmt: str, u=Depends(user)):
        from . import exporter as ex
        if name not in ex.DATASETS or fmt not in ("csv", "xlsx"):
            raise HTTPException(404, "Unknown export")
        guard(u, "read")
        qp = request.query_params
        f = inv.parse_filters(qp)
        if name == "devices":
            devs, _ = data(soon_days())
            rows = ex.device_rows([d for d in devs if inv.device_matches(d, f)])
        elif name == "certs":
            rows = ex.cert_rows(cert_list(f))
        elif name == "targets":
            rows = ex.target_rows(svc.schedule_overview(**{k: (qp.get(k) or None) for k in ("exposure", "issuer_type", "group")}))
        elif name == "expiring":
            f, items = report_items(request)
            from .fips_guidance import MODES
            rows = ex.expiring_rows(items, MODES)
        else:
            rows = ex.audit_rows(audit_query(qp, 100000))
        cols = ex.pick(name, qp.get("cols"))
        title = ex.DATASETS[name][0]
        used = {k: v for k, v in qp.items() if v and k != "cols"}
        audit.record(db, u, "list.export", f"{name}.{fmt}", {"rows": len(rows), "columns": len(cols), "filters": used})
        stamp = now_iso()[:10]
        fn = f"acr-{name}-{stamp}.{fmt}"
        hdr = {"Content-Disposition": f'attachment; filename="{fn}"', "Cache-Control": "no-store"}
        if fmt == "csv":
            return Response(ex.to_csv(cols, rows), media_type="text/csv; charset=utf-8", headers=hdr)
        return Response(ex.to_xlsx(cols, rows, title), headers=hdr,
                        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

    def facts_for(r):
        """preflight facts for the level rules; a FIPS / FIPS-CC crypto mode (detected or manual) counts as fips_cc."""
        return {**(r.get("identity") or {}), **({"fips_cc": True} if r.get("fips") else {})}

    def wizard_ctx(request, cert=None):
        devs, _ = data()
        rows = {d["id"]: d for d in device_rows()}
        support = {}
        for d in devs:
            r = rows.get(d["id"], {})
            support[d["id"]] = {lid: list(levels.support(d["kind"], lid, facts_for(r))) for lid in levels.LEVELS}
        issuers = []
        for i in db.q("SELECT id,name,kind,settings,enabled FROM issuers ORDER BY name"):
            title, text = inv.ISSUER_HELP.get(i["kind"], (issuer_label({"issuer_kind": i["kind"], "issuer_settings": i["settings"]}), "A certificate service connected by your admin."))
            from .dns_readiness import ca_identifier as _caid
            issuers.append({**i, "public": bool(_caid(i["kind"], json.loads(i["settings"] or "{}"))),
                            "label": issuer_label({"issuer_kind": i["kind"], "issuer_settings": i["settings"]}), "title": title, "text": text,
                            "levels": sorted(inv.ACME_LEVELS) if i["kind"] == "acme" else None})
        existing = []
        if cert:
            existing = [t["device_id"] for t in db.q("SELECT device_id FROM targets WHERE cert_id=?", (cert["id"],))]
        level_data = {"support": support, "acme": [i["id"] for i in issuers if i["kind"] == "acme"], "acme_levels": sorted(inv.ACME_LEVELS),
                      "acme_reason": inv.ACME_REASON, "recommend": ["ec256", "rsa3072", "ec384", "rsa4096"],
                      "labels": {k: v.label for k, v in levels.LEVELS.items()}}
        return dict(devices=devs, support=support, issuers=issuers, level_data=level_data, levels=levels.LEVELS, presets=inv.LEVEL_PRESETS,
                    acme_reason=inv.ACME_REASON, windows=db.q("SELECT id,name FROM windows ORDER BY name"), customers=customers(),
                    g=inv.GLOSSARY, cert=cert, existing=existing, binding_help=inv.BINDING_HELP,
                    pre=[int(x) for x in request.query_params.getlist("device") if x.isdigit()],
                    crumbs=[("Certificates", "/certs"), ("Update a certificate" if cert else "Add a certificate", None)])

    @app.get("/certs/new", response_class=HTMLResponse)
    def cert_wizard(request: Request, u=Depends(user)):
        cid = request.query_params.get("cert")
        cert = None
        if cid and cid.isdigit():
            cert = db.q("SELECT c.*, i.name issuer_name FROM certificates c JOIN issuers i ON i.id=c.issuer_id WHERE c.id=?", (int(cid),), one=True)
            if cert:
                cert["sans_list"] = json.loads(cert["sans"])
                cert["policy"] = svc.get_policy("cert", cert["id"])
        return page(request, "cert_wizard.html", **wizard_ctx(request, cert))

    @app.post("/certs/wizard")
    def cert_wizard_post(request: Request, csrf: str = Form(""), devices: list[str] = Form([]), issuer: str = Form(""),
                         common_name: str = Form(""), sans: str = Form(""), level: str = Form("ec256"), key_exception: str = Form(""),
                         schedule: str = Form("auto"), renew_days: str = Form(""), window: str = Form(""), auto_install: str = Form(""),
                         issue_now: str = Form(""), customer: str = Form(""), cert_id: str = Form(""), name: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        p = guard(u, "edit")
        from . import cryptopolicy
        dids = [int(x) for x in devices if str(x).isdigit()]
        if level not in levels.LEVELS:
            raise HTTPException(400, "Pick an encryption level.")
        iss = db.q("SELECT * FROM issuers WHERE id=? OR name=?", (issuer, issuer), one=True) if issuer else None
        cert = svc._cert(int(cert_id)) if cert_id.isdigit() else None
        if not cert and not iss:
            raise HTTPException(400, "Pick who issues the certificate (step 3).")
        if iss and iss["kind"] == "acme" and level not in inv.ACME_LEVELS:
            raise HTTPException(400, inv.ACME_REASON)
        if iss and not cert:
            from .dns_readiness import ca_identifier as _caid
            sc, why = inv.names_scope([common_name.strip(), *sans.replace(",", " ").split()])
            if sc == "internal" and _caid(iss["kind"], json.loads(iss["settings"] or "{}")):
                raise HTTPException(400, f"{iss['name']} is a public CA and will not issue for internal names: {why}. Pick your company CA (step 3) or use a public name.")
        # same device-level rules as deploy: refuse a level a chosen device is known not to take
        rows_by_id = {r["id"]: r for r in device_rows()}
        for d in [rows_by_id[i] for i in dids if i in rows_by_id]:
            st, why = levels.support(d["kind"], level, facts_for(d))
            if st == levels.NO:
                raise HTTPException(400, f"{d['name']} cannot use {levels.get(level).label}: {why}")
        try:
            cryptopolicy.check_key_type(level, allow_exception=bool(key_exception.strip()))
        except ValueError as e:
            raise HTTPException(400, str(e))
        cust = inv.customer_of(customer)[:120]
        try:
            if cert:
                guard(u, "edit", {cert.get("team")})
                cid = cert["id"]
                db.ex("UPDATE certificates SET key_type=?, key_exception=?, customer=? WHERE id=?",
                      (level, key_exception.strip() or None, cust, cid))
                audit.record(db, u, "cert.update", cert["name"], {"key": level, "customer": cust})
            else:
                cn = common_name.strip().lower()
                if not cn:
                    raise HTTPException(400, "Type the main web address (step 2).")
                base = re.sub(r"[^A-Za-z0-9_.-]+", "-", (name.strip() or cn.replace("*", "wildcard")))[:60] or "cert"
                nm, n = base, 2
                while db.q("SELECT 1 FROM certificates WHERE name=?", (nm,), one=True):
                    nm, n = f"{base}-{n}", n + 1
                extra = [s.strip().lower() for s in sans.replace(",", " ").split() if s.strip()]
                cid = svc.add_cert(nm, iss["name"], cn, list(dict.fromkeys([cn, *extra])), level, "", actor=u,
                                   key_exception=key_exception.strip() or None)
                db.ex("UPDATE certificates SET customer=? WHERE id=?", (cust, cid))
        except ValueError as e:
            raise HTTPException(400, str(e))
        have = {t["device_id"] for t in db.q("SELECT device_id FROM targets WHERE cert_id=?", (cid,))}
        live = auto_install == "1" and not cfg.dry_run_only
        for did in dids:
            if did in have:
                continue
            d = svc._device(did)
            b = json.loads(d["settings"] or "{}").get("default_binding") or {}
            svc.add_target(cid, did, b, dry_run=not live, actor=u)
        cur = svc.get_policy("cert", cid)
        pol = dict(cur)
        if schedule == "days" and renew_days.strip().isdigit():
            pol["renew_before_days"] = max(1, min(365, int(renew_days)))
        elif schedule == "auto":
            pol.pop("renew_before_days", None)
        if window.strip().isdigit():
            pol["windows"] = [int(window)]
        elif window == "none":
            pol.pop("windows", None)
        if pol != cur:
            svc.set_policy("cert", cid, pol, actor=u)
        msg = "saved"
        if issue_now == "1":
            if svc.needs_approval(p, "renew_now"):
                r = svc.request(p, "renew_now", {"certs": [cid]}, {db.q("SELECT team FROM certificates WHERE id=?", (cid,), one=True)["team"]})
                return RedirectResponse(f"/approvals?msg=request+{r['approval']}+waits+for+approval", 303)
            guard(u, "renew_now")
            bg(svc.issue, cid, actor=u)
            msg = "issuing"
        return RedirectResponse(f"/certs/{cid}?msg={msg}", 303)

    # ---------- reports ----------
    def report_items(request):
        f = inv.parse_filters(request.query_params)
        if not request.query_params.get("within") and "within" not in request.query_params:
            f["within"] = "30"
        _, items = data(soon_days())
        return f, inv.sort_items([i for i in items if inv.item_matches(i, f)])

    @app.get("/reports/expiring", response_class=HTMLResponse)
    def report_page(request: Request, u=Depends(user)):
        f, items = report_items(request)
        devs, _ = data()
        return page(request, "report_expiring.html", f=f, items=items, status=inv.STATUS, facets=inv.facets(devs), customers=customers(),
                    qs=inv.qs, generated=now_iso(), crumbs=[("Reports", None), ("Expiring certificates", None)])

    @app.get("/reports/expiring.csv")
    def report_csv(request: Request, u=Depends(user)):
        f, items = report_items(request)
        audit.record(db, u, "report.export", "expiring.csv", {k: v for k, v in f.items() if v})
        return Response(inv.to_csv(items), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="acr-expiring-{f["within"] or "all"}d.csv"', "Cache-Control": "no-store"})

    @app.get("/api/reports/expiring")
    def api_report(request: Request, u=Depends(user)):
        f, items = report_items(request)
        keep = ("status", "days", "not_after", "name", "cn", "device", "device_id", "customer", "device_type", "manufacturer", "issuer", "source",
                "cert_id", "reason", "mode")
        return {"filters": f, "count": len(items), "items": [{k: i.get(k) for k in keep} for i in items]}

    @app.get("/api/inventory")
    def api_inventory(request: Request, u=Depends(user)):
        f = inv.parse_filters(request.query_params)
        devs, items = data(soon_days())
        shown = [d for d in devs if inv.device_matches(d, f)]
        return {"filters": f, "summary": inv.summary(items),
                "tree": [{"customer": c["name"], "count": c["count"], "status": c["status"],
                          "types": [{"type": t["name"], "count": t["count"], "vendors": [{"manufacturer": v["name"], "count": v["count"],
                                                                                          "devices": [d["id"] for d in v["devices"]]} for v in t["vendors"]]}
                                    for t in c["types"]]} for c in inv.tree(shown)],
                "devices": [{k: d[k] for k in ("id", "name", "kind", "host", "customer", "device_type", "manufacturer", "mode", "mode_source", "status", "next_days", "managed", "found")}
                            for d in shown]}

    # ---------- help (offline copy of the docs when installed from source / MSI; online link otherwise) ----------
    @app.get("/help/{name}", response_class=HTMLResponse)
    def help_page(request: Request, name: str, u=Depends(user)):
        fn = HELP_DOCS.get(name)
        if not fn:
            raise HTTPException(404, "no such help page")
        p = DOCS / fn
        from . import version
        online = f"{version.LATEST_URL}/docs/{fn}"
        body = md_to_html(p.read_text(encoding="utf-8")) if p.exists() else None
        return page(request, "help_doc.html", title=fn.replace(".md", "").replace("-", " ").title(), body=body, online=online,
                    crumbs=[("Help", None), (fn, None)])
