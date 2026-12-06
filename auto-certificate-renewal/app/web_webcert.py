"""Settings > Web certificate: show, replace and renew ACR's own web UI certificate (admins only, CSRF, audited).
A guided flow first (how is ACR reached? -> suggested source + names), with import / CSR / self-signed under Advanced.
The swap, reload, verify and rollback logic lives in webcert.py; this module is only the pages."""
import json
import threading

from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import cryptopolicy, webcert
from .dns_readiness import ca_identifier
from .inventory import name_scope
from .web_settings import add_section

add_section("webcert", "Web certificate", "/settings/web-certificate", "lock", 35, "The certificate people see when they open ACR.")

REACH = {"internal": ("Internal only", "People reach ACR by a company name or an IP address on your network."),
         "public": ("Internet-facing", "ACR is reachable from the internet by a public name."),
         "both": ("Both", "Some people connect from inside, some from outside.")}
def _plain(e: Exception) -> str:
    """Admin-facing text for a failed background job: our own errors read as sentences, unexpected ones keep their type."""
    m = str(e).replace("AdapterError: ", "", 1)
    return (m if type(e).__name__ in ("WebCertError", "AdapterError", "IssuerError") else f"{type(e).__name__}: {m}")[:500]


JOB: dict = {"running": False, "what": "", "started": None, "result": None}


def _issuer_kind(row):
    return row["kind"], json.loads(row["settings"] or "{}")


def register(app, svc, page, user, csrf_ok, guard):
    db = svc.db

    def admin(u):
        return guard(u, "settings")

    def issuers(reach):
        out = []
        rows = {x["id"]: x for x in svc.issuer_rows()}
        for r in db.q("SELECT * FROM issuers WHERE enabled=1 ORDER BY name"):
            kind, s = _issuer_kind(r)
            public = bool(ca_identifier(kind, s))
            if reach == "internal" and public:
                continue
            if reach in ("public", "both") and not public:
                continue
            k = rows.get(r["id"])
            out.append({"id": r["id"], "name": r["name"], "kind": kind, "public": public, "title": (k["kind_info"].title if k and k["kind_info"] else kind),
                        "dns": s.get("dns_account") or ""})
        return out

    def prefill(request, reach):
        ln = webcert.local_names(request.headers.get("host", ""))
        names = []
        if reach == "internal":
            names = [ln["hostname"]] + ([ln["reached"]] if ln["reached"] and ln["reached"] != ln["hostname"] else []) + ln["ips"]
            names = [n for n in names if n and n != "localhost"]
        else:
            cands = [ln["env_public"], ln["reached"], ln["hostname"]]
            names = [n for n in cands if n and name_scope(n)[0] == "external"][:1]
        return {"names": " ".join(dict.fromkeys(names)), "local": ln}

    def ctx(request, **kw):
        st = webcert.manage_status()
        cur = None
        err = None
        if st["enabled"]:
            try:
                cur = webcert.current(st["paths"])
            except Exception as e:
                err = f"The certificate file could not be read: {e}"
        reach = request.query_params.get("reach", "")
        reach = reach if reach in REACH else ""
        m = webcert.managed(svc) if st["enabled"] else None
        mrow = None
        if m and m["target"]:
            sch = None
            try:
                sch = svc.schedule_for(m["target"])
            except Exception:
                pass
            mrow = {**m, "sched": sch}
        has_sources = bool(db.q("SELECT 1 FROM issuers WHERE enabled=1 LIMIT 1", one=True))
        c = dict(st=st, cur=cur, cur_err=err, reach=reach, reach_info=REACH, issuers=issuers(reach) if reach else [], keys=webcert.KEY_CHOICES,
                 pre=prefill(request, reach) if reach else None, managed=mrow, history=webcert.history(svc)[:10], csr=webcert.csr_pending(svc),
                 job=JOB, fips=app.state.fips, policy_keys=cryptopolicy.APPROVED_KEYS, has_sources=has_sources, current="webcert",
                 sections=None, result=None, error=None, csr_text=None, dry_run=svc.cfg.dry_run_only,
                 crumbs=[("Settings", "/settings"), ("Web certificate", None)])
        c.update(kw)
        return c

    def show(request, **kw):
        return page(request, "webcert.html", **ctx(request, **kw))

    async def form(request, u):
        f = await request.form()
        csrf_ok(request, f.get("csrf", ""))
        admin(u)
        return f

    async def upload(f, key, limit=webcert.MAX_UPLOAD) -> bytes:
        v = f.get(key)
        if v is None or isinstance(v, str):
            return (v or "").encode() if isinstance(v, str) else b""
        data = await v.read(limit + 1)
        if len(data) > limit:
            raise webcert.WebCertError("that file is too large for a certificate or key")
        return data

    def fail(request, e, **kw):
        return show(request, error=str(e), **kw)

    @app.get("/settings/web-certificate")
    def webcert_page(request: Request, u=Depends(user)):
        admin(u)
        return show(request)

    # ---- (a) get a new certificate from a configured source
    @app.post("/settings/web-certificate/issue")
    async def issue(request: Request, u=Depends(user)):
        f = await form(request, u)
        reach = f.get("reach", "")
        try:
            if f.get("ack") != "1":
                raise webcert.WebCertError("Tick the box to confirm you understand the page will reconnect and browsers may need to trust the new certificate.")
            if JOB["running"]:
                raise webcert.WebCertError("a certificate request is already running")
            names = webcert.parse_names(f.get("names", ""))
            level, exc = f.get("key_type", "ec384"), f.get("key_exception", "")
            webcert._check_level(level, exc)
            row = db.q("SELECT * FROM issuers WHERE id=? AND enabled=1", (f.get("issuer", ""),), one=True)
            if not row:
                raise webcert.WebCertError("pick a certificate source")
            kind, s = _issuer_kind(row)
            webcert.check_issuer_names(kind, s, names)
            if not webcert.manage_status()["enabled"]:
                raise webcert.WebCertError(webcert.manage_status()["reason"])
            auto = f.get("autorenew") == "1"
            webcert.ensure_managed(svc, row["name"], names, level, actor=u, exception=exc, autorenew=auto)
        except (webcert.WebCertError, ValueError) as e:
            return fail(request, e, reach=reach if reach in REACH else "")

        def go():
            JOB.update(running=True, what=f"Getting a certificate from {row['name']} for {', '.join(names)}", started=webcert.now_iso(), result=None)
            try:
                r = webcert.issue_and_apply(svc, actor=u)
                JOB["result"] = {"ok": True, "message": "The new certificate is installed and the server presents it."}
            except Exception as e:
                JOB["result"] = {"ok": False, "message": _plain(e)}
            finally:
                JOB["running"] = False
        threading.Thread(target=go, daemon=True, name="acr-webcert-issue").start()
        return RedirectResponse("/settings/web-certificate?msg=issuing", 303)

    # ---- (b) import
    @app.post("/settings/web-certificate/import")
    async def import_(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            cert = await upload(f, "cert_file") or (f.get("cert_text") or "").encode()
            key = await upload(f, "key_file") or (f.get("key_text") or "").encode()
            pw = f.get("password") or None
            if cert[:5] != b"-----" and cert:
                cert, key = webcert.from_pfx(cert, pw)  # PFX / PKCS#12 with chain
            else:
                if not cert:
                    raise webcert.WebCertError("choose a certificate file (PEM or PFX)")
                if not key:
                    raise webcert.WebCertError("choose the private key file (PEM), or import a PFX that contains it")
                key = webcert.certs.key_pem(webcert.load_key(key, pw.encode() if pw else None))
            res = await run_in_threadpool(webcert.apply, svc, cert, key, actor=u, source="import", key_exception=f.get("key_exception", "") != "")
        except (webcert.WebCertError, ValueError) as e:
            return fail(request, e)
        return show(request, result=res)

    # ---- (c) CSR for an outside CA
    @app.post("/settings/web-certificate/csr")
    async def csr_make(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            names = webcert.parse_names(f.get("names", ""))
            text = webcert.csr_create(svc, names, f.get("key_type", "ec384"), actor=u, exception=f.get("key_exception", ""))
        except (webcert.WebCertError, ValueError) as e:
            return fail(request, e)
        return show(request, csr_text=text)

    @app.post("/settings/web-certificate/csr/upload")
    async def csr_upload(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            pem = await upload(f, "cert_file") or (f.get("cert_text") or "").encode()
            res = await run_in_threadpool(webcert.csr_finish, svc, pem, actor=u)
        except (webcert.WebCertError, ValueError) as e:
            return fail(request, e)
        return show(request, result=res)

    @app.post("/settings/web-certificate/csr/cancel")
    async def csr_cancel(request: Request, u=Depends(user)):
        await form(request, u)
        webcert.csr_cancel(svc, actor=u)
        return RedirectResponse("/settings/web-certificate?msg=saved", 303)

    # ---- (d) self-signed
    @app.post("/settings/web-certificate/selfsign")
    async def selfsign(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            if f.get("ack") != "1":
                raise webcert.WebCertError("Tick the box to confirm.")
            names = webcert.parse_names(f.get("names", ""))
            days = max(1, min(825, int(f.get("days") or webcert.SELF_SIGNED_DAYS)))
            exc = f.get("key_exception", "")
            cert, key = webcert.self_signed(names, f.get("key_type", "ec384"), days, exc)
            res = await run_in_threadpool(webcert.apply, svc, cert, key, actor=u, source="selfsign", key_exception=bool(exc.strip()))
        except (webcert.WebCertError, ValueError) as e:
            return fail(request, e)
        return show(request, result=res)

    @app.post("/settings/web-certificate/rollback")
    async def rollback(request: Request, u=Depends(user)):
        f = await form(request, u)
        try:
            if f.get("ack") != "1":
                raise webcert.WebCertError("Tick the box to confirm the rollback.")
            res = await run_in_threadpool(webcert.rollback, svc, actor=u)
        except (webcert.WebCertError, ValueError) as e:
            return fail(request, e)
        return show(request, result={**res, "info": webcert.describe(webcert.paths().cert.read_bytes()), "warnings": [], "note": "The previous certificate is back."})

    @app.post("/settings/web-certificate/autorenew")
    async def autorenew(request: Request, u=Depends(user)):
        f = await form(request, u)
        if not webcert.managed(svc):
            return fail(request, webcert.WebCertError("Get a certificate from one of your sources first (guided step below); only a certificate ACR issues can renew by itself."))
        webcert.set_autorenew(svc, f.get("on") == "1", actor=u)
        return RedirectResponse("/settings/web-certificate?msg=saved#renewal", 303)

    @app.post("/settings/web-certificate/renew-now")
    async def renew_now(request: Request, u=Depends(user)):
        f = await form(request, u)
        if JOB["running"] or not webcert.managed(svc):
            return RedirectResponse("/settings/web-certificate", 303)

        def go():
            JOB.update(running=True, what="Renewing the web certificate now", started=webcert.now_iso(), result=None)
            try:
                webcert.issue_and_apply(svc, actor=u)
                JOB["result"] = {"ok": True, "message": "Renewed: the server presents the new certificate."}
            except Exception as e:
                JOB["result"] = {"ok": False, "message": _plain(e)}
            finally:
                JOB["running"] = False
        threading.Thread(target=go, daemon=True, name="acr-webcert-renew").start()
        return RedirectResponse("/settings/web-certificate?msg=issuing", 303)

    @app.post("/settings/web-certificate/dismiss")
    async def dismiss(request: Request, u=Depends(user)):
        await form(request, u)
        webcert.dismiss_nudge(svc, actor=u)
        return RedirectResponse("/", 303)
