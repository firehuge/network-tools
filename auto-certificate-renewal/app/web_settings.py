"""Settings > Certificate sources and DNS & cloud accounts (admin only, CSRF-protected, audited without secret values)."""
import threading

from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit
from .reports import redact
from .sources import CLI_ONLY, DNS_KINDS, GUIDE_ONLY_DNS, ISSUER_KINDS, friendly_test
from . import guides

# Settings sections (sub-navigation). Other modules add theirs with add_section(), e.g. SMTP / monitoring integrations:
#   from app.web_settings import add_section; add_section("smtp", "Email (SMTP)", "/settings/smtp", "mail", order=40)
SECTIONS: list[dict] = []


def add_section(sid: str, title: str, href: str, icon: str = "gear", order: int = 50, blurb: str = ""):
    if not any(x["id"] == sid for x in SECTIONS):
        SECTIONS.append({"id": sid, "title": title, "href": href, "icon": icon, "order": order, "blurb": blurb})
        SECTIONS.sort(key=lambda x: x["order"])


add_section("sources", "Certificate sources", "/settings#sources", "cert", 10, "Who signs your certificates.")
add_section("dns", "DNS & cloud accounts", "/settings#dns", "server", 20, "Where ACR adds the temporary proof record.")
add_section("domains", "Domains & readiness", "/settings/domains", "check", 30, "Is each domain ready for automatic certificates?")
add_section("integrations", "Integrations", "/settings/integrations", "link", 40, "Email reports, revocation checks, monitoring API.")


def register(app, svc, page, user, csrf_ok, guard):
    db = svc.db

    def admin(u):
        return guard(u, "settings")

    def ctx(**kw):
        return dict(sections=SECTIONS, issuers=svc.issuer_rows(), dns=svc.dns_rows(), env_dns=svc.env_dns(), issuer_kinds=ISSUER_KINDS, dns_kinds=DNS_KINDS,
                    cli_only=CLI_ONLY, dns_names=[r["name"] for r in db.q("SELECT name FROM dns_accounts ORDER BY name")], **kw)

    def run_test(fn, kind):
        res = {}

        def go():
            try:
                res["out"] = fn()
            except Exception as e:
                res["err"] = f"{type(e).__name__}: {e}"
        t = threading.Thread(target=go, daemon=True)
        t.start()
        t.join(45)
        if "out" in res:
            out = res["out"] if isinstance(res["out"], dict) else {"ok": bool(res["out"])}
            ok = bool(out.get("ok", True))
            detail = redact(str({k: v for k, v in out.items() if k != "ok"}))[:400]
        else:
            ok, detail = False, redact(res.get("err") or "TimeoutError: no answer after 45 seconds")[:400]
        return {"ok": ok, "message": friendly_test(kind, ok, detail), "detail": detail}

    @app.get("/settings")
    def settings_home(request: Request, u=Depends(user)):
        admin(u)
        return page(request, "settings.html", crumbs=[("Settings", None)], **ctx(test=None))

    @app.get("/settings/sources/new")
    def source_new(request: Request, kind: str = "", u=Depends(user)):
        admin(u)
        k = ISSUER_KINDS.get(kind)
        return page(request, "source_form.html", k=k, row=None, kinds=ISSUER_KINDS, what="source", dns_names=ctx()["dns_names"],
                    guide=guides.guide(kind, "ca") if k else None,
                    crumbs=[("Settings", "/settings"), ("Certificate sources", "/settings#sources"), ("Add", None)])

    @app.get("/settings/sources/{iid}")
    def source_edit(request: Request, iid: int, u=Depends(user)):
        admin(u)
        row = next((r for r in svc.issuer_rows() if r["id"] == iid), None)
        if not row:
            raise HTTPException(404, "no such source")
        return page(request, "source_form.html", k=row["kind_info"], row=row, kinds=ISSUER_KINDS, what="source", dns_names=ctx()["dns_names"],
                    guide=guides.guide(row["kind"], "ca"),
                    crumbs=[("Settings", "/settings"), ("Certificate sources", "/settings#sources"), (row["name"], None)])

    @app.post("/settings/sources")
    async def source_save(request: Request, u=Depends(user)):
        form = dict(await request.form())
        csrf_ok(request, form.get("csrf", ""))
        admin(u)
        iid = form.get("id")
        try:
            iid = svc.save_issuer(form.get("kind", ""), form.get("name", ""), form, int(iid) if iid and iid.isdigit() else None, actor=u)
        except ValueError as e:
            k = ISSUER_KINDS.get(form.get("kind", ""))
            row = next((r for r in svc.issuer_rows() if str(r["id"]) == str(form.get("id"))), None)
            return page(request, "source_form.html", k=k, row=row, kinds=ISSUER_KINDS, what="source", error=str(e), posted=form,
                        dns_names=ctx()["dns_names"], crumbs=[("Settings", "/settings"), ("Certificate sources", None)])
        return RedirectResponse(f"/settings?msg=saved#source-{iid}", 303)

    @app.post("/settings/sources/{iid}/enabled")
    async def source_enabled(request: Request, iid: int, u=Depends(user)):
        form = await request.form()
        csrf_ok(request, form.get("csrf", ""))
        admin(u)
        svc.set_issuer_enabled(iid, form.get("enabled") == "1", actor=u)
        return RedirectResponse("/settings?msg=saved#sources", 303)

    @app.post("/settings/sources/{iid}/test")
    async def source_test(request: Request, iid: int, u=Depends(user)):
        form = await request.form()
        csrf_ok(request, form.get("csrf", ""))
        admin(u)
        row = db.q("SELECT name, kind FROM issuers WHERE id=?", (iid,), one=True)
        if not row:
            raise HTTPException(404, "no such source")
        r = run_test(lambda: svc.issuer_obj(iid).check(), row["kind"])
        audit.record(db, u, "issuer.test", row["name"], {"ok": r["ok"]})
        return page(request, "settings.html", crumbs=[("Settings", None)], **ctx(test={"what": "source", "id": iid, "name": row["name"], **r}))

    # ---- DNS & cloud accounts
    @app.get("/settings/dns/new")
    def dns_new(request: Request, kind: str = "", u=Depends(user)):
        admin(u)
        if kind in GUIDE_ONLY_DNS:
            return RedirectResponse(f"/settings/dns/guide/{kind}", 303)
        k = DNS_KINDS.get(kind)
        return page(request, "source_form.html", k=k, row=None, kinds=DNS_KINDS, what="dns", guide=guides.guide(kind, "dns") if k else None,
                    guide_only=GUIDE_ONLY_DNS,
                    crumbs=[("Settings", "/settings"), ("DNS & cloud accounts", "/settings#dns"), ("Add", None)])

    @app.get("/settings/dns/{aid}")
    def dns_edit(request: Request, aid: int, u=Depends(user)):
        admin(u)
        row = next((r for r in svc.dns_rows() if r["id"] == aid), None)
        if not row:
            raise HTTPException(404, "no such DNS account")
        return page(request, "source_form.html", k=row["kind_info"], row=row, kinds=DNS_KINDS, what="dns", guide=guides.guide(row["kind"], "dns"),
                    crumbs=[("Settings", "/settings"), ("DNS & cloud accounts", "/settings#dns"), (row["name"], None)])

    @app.get("/settings/dns/guide/{key}")
    def dns_guide(request: Request, key: str, u=Depends(user)):
        admin(u)
        if key not in GUIDE_ONLY_DNS:
            raise HTTPException(404, "no such guide")
        return page(request, "dns_guide.html", key=key, title=GUIDE_ONLY_DNS[key], guide=guides.guide(key, "dns"),
                    acmedns=guides.guide("acme-dns", "dns"), sections=SECTIONS,
                    crumbs=[("Settings", "/settings"), ("DNS & cloud accounts", "/settings#dns"), (GUIDE_ONLY_DNS[key], None)])

    @app.post("/settings/dns")
    async def dns_save(request: Request, u=Depends(user)):
        form = dict(await request.form())
        csrf_ok(request, form.get("csrf", ""))
        admin(u)
        aid = form.get("id")
        try:
            aid = svc.save_dns(form.get("kind", ""), form.get("name", ""), form, int(aid) if aid and aid.isdigit() else None, actor=u)
        except ValueError as e:
            row = next((r for r in svc.dns_rows() if str(r["id"]) == str(form.get("id"))), None)
            return page(request, "source_form.html", k=DNS_KINDS.get(form.get("kind", "")) or DNS_KINDS["route53"], row=row, kinds=DNS_KINDS,
                        what="dns", error=str(e), guide=guides.guide(form.get("kind", ""), "dns"), posted=form, crumbs=[("Settings", "/settings"), ("DNS & cloud accounts", None)])
        return RedirectResponse(f"/settings?msg=saved#dns-{aid}", 303)

    @app.post("/settings/dns/{aid}/enabled")
    async def dns_enabled(request: Request, aid: int, u=Depends(user)):
        form = await request.form()
        csrf_ok(request, form.get("csrf", ""))
        admin(u)
        svc.set_dns_enabled(aid, form.get("enabled") == "1", actor=u)
        return RedirectResponse("/settings?msg=saved#dns", 303)

    @app.post("/settings/dns/{aid}/test")
    async def dns_test(request: Request, aid: int, u=Depends(user)):
        """Route 53: ListResourceRecordSets on the zone (read-only); nothing is written."""
        form = await request.form()
        csrf_ok(request, form.get("csrf", ""))
        admin(u)
        row = db.q("SELECT name, kind FROM dns_accounts WHERE id=?", (aid,), one=True)
        if not row:
            raise HTTPException(404, "no such DNS account")
        r = run_test(lambda: svc.dns_provider(aid).check(), row["kind"])
        audit.record(db, u, "dns_account.test", row["name"], {"ok": r["ok"]})
        return page(request, "settings.html", crumbs=[("Settings", None)], **ctx(test={"what": "dns", "id": aid, "name": row["name"], **r}))


def register_domains(app, svc, page, user, csrf_ok, guard):
    """Settings > Domains & readiness: CAA / NS / test TXT / CNAME checks and an add-only "Fix it"."""
    from fastapi import Form
    from fastapi.concurrency import run_in_threadpool
    from . import dns_readiness as dr
    db = svc.db

    def suggestions():
        names = set()
        for c in db.q("SELECT common_name, sans FROM certificates"):
            import json as _j
            for n in [c["common_name"], *_j.loads(c["sans"] or "[]")]:
                if n and "." in n:
                    names.add(n.lower())
        return sorted(names)[:30]

    def form_ctx(**kw):
        return dict(sections=SECTIONS, accounts=db.q("SELECT id, name, kind, enabled FROM dns_accounts ORDER BY name"),
                    issuers=db.q("SELECT id, name, kind, settings FROM issuers ORDER BY name"), suggestions=suggestions(),
                    crumbs=[("Settings", "/settings"), ("Domains & readiness", None)], **kw)

    def resolve(account: str, issuer: str):
        prov, pkind = None, ""
        if account.isdigit():
            row = db.q("SELECT id, kind, enabled FROM dns_accounts WHERE id=?", (int(account),), one=True)
            if row and row["enabled"]:
                prov, pkind = svc.dns_provider(row["id"]), row["kind"]
        ca, iname = None, ""
        if issuer.isdigit():
            import json as _j
            i = db.q("SELECT name, kind, settings FROM issuers WHERE id=?", (int(issuer),), one=True)
            if i:
                ca, iname = dr.ca_identifier(i["kind"], _j.loads(i["settings"] or "{}")), i["name"]
        return prov, pkind, ca, iname

    @app.get("/settings/domains")
    def domains_page(request: Request, u=Depends(user)):
        guard(u, "settings")
        return page(request, "domains.html", **form_ctx(result=None, f={}))

    @app.post("/settings/domains/check")
    async def domains_check(request: Request, csrf: str = Form(""), domain: str = Form(...), account: str = Form(""), issuer: str = Form(""),
                            wildcard: str = Form(""), quick: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "settings")
        f = {"domain": domain.strip(), "account": account, "issuer": issuer, "wildcard": wildcard, "quick": quick}
        try:
            prov, pkind, ca, iname = resolve(account, issuer)
            res = await run_in_threadpool(dr.run, domain, ca, wildcard == "1", prov, pkind, None, quick != "1")
            err = None
        except Exception as e:
            res, err = None, redact(f"{type(e).__name__}: {e}")[:300]
        if res:
            audit.record(db, u, "dns.readiness", res.domain, {"checks": {c.id: c.status for c in res.checks}, "plan": len(res.plan)})
        return page(request, "domains.html", **form_ctx(result=res, error=err, f=f, ca=ca if res else None, can_fix=bool(res and prov is not None and hasattr(prov, "add_values"))))

    @app.post("/settings/domains/fix")
    async def domains_fix(request: Request, csrf: str = Form(""), domain: str = Form(...), account: str = Form(""), issuer: str = Form(""),
                          wildcard: str = Form(""), confirm: str = Form(""), u=Depends(user)):
        """Recomputes the plan server-side (never trusts posted records), shows it, and applies it only with confirm=yes."""
        csrf_ok(request, csrf)
        guard(u, "settings")
        f = {"domain": domain.strip(), "account": account, "issuer": issuer, "wildcard": wildcard}
        prov, pkind, ca, iname = resolve(account, issuer)
        res = await run_in_threadpool(dr.run, domain, ca, wildcard == "1", prov, pkind, None, False)
        if confirm != "yes" or not res.plan:
            return page(request, "domains.html", **form_ctx(result=res, f=f, ca=ca, confirm_plan=True, can_fix=prov is not None and hasattr(prov, "add_values")))
        try:
            done = await run_in_threadpool(dr.apply, prov, res.plan)
            audit.record(db, u, "dns.fix", res.domain, {"added": done, "account": account})
            msg, err = f"Added {len(done)} record(s). DNS caches may need a few minutes; run the check again.", None
        except Exception as e:
            msg, err = None, redact(f"{type(e).__name__}: {e}")[:300]
            audit.record(db, u, "dns.fix.failed", res.domain, {"error": err})
        return page(request, "domains.html", **form_ctx(result=res, f=f, ca=ca, fixed=msg, error=err, can_fix=True))
