"""Generate & export (manual fallback): GUI form + API. Key exports are permission-checked, password-protected and audited."""
from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from .export import FORMATS, INSTRUCTIONS, KEY_FORMATS, ExportDenied, Exporter, fips_strict
from .rbac import Forbidden


def register(app, svc, page, user, csrf_ok):
    ex = Exporter(svc)

    def run(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except (ExportDenied, Forbidden) as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))

    def download(fname, data, mime, warnings):
        h = {"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"}
        if warnings:
            h["X-ACR-Warning"] = " | ".join(warnings)
        return Response(data, media_type=mime, headers=h)

    @app.get("/certs/{cid}/export")
    def export_page(request: Request, cid: int, u=Depends(user)):
        c = svc._cert(cid)
        return page(request, "export.html", c=c, formats=FORMATS, key_formats=KEY_FORMATS, instructions=INSTRUCTIONS,
                    fips=fips_strict(svc), policy=svc.setting("key_export", "allow"), me=svc.principal(u))

    @app.post("/certs/{cid}/export")
    def export_post(request: Request, cid: int, csrf: str = Form(""), fmt: str = Form(...), password: str = Form(""),
                    legacy: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        return download(*run(ex.export, svc.principal(u), cid, fmt, password, legacy == "on"))

    @app.post("/certs/{cid}/csr")
    def csr_post(request: Request, cid: int, csrf: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        csr = run(ex.generate_csr, svc.principal(u), cid)
        return download(f"{svc._cert(cid)['name']}.csr", csr, "application/pkcs10", [])

    @app.post("/certs/{cid}/import-signed")
    def import_post(request: Request, cid: int, csrf: str = Form(""), cert_pem: str = Form(...), u=Depends(user)):
        csrf_ok(request, csrf)
        vid = run(ex.import_signed, svc.principal(u), cid, cert_pem.encode())
        from fastapi.responses import RedirectResponse
        return RedirectResponse(f"/certs/{cid}?msg=imported+version+{vid}", 303)

    @app.post("/certs/{cid}/sign-csr")
    def sign_post(request: Request, cid: int, csrf: str = Form(""), csr_pem: str = Form(...), u=Depends(user)):
        csrf_ok(request, csrf)
        leaf, chain = run(ex.sign_device_csr, svc.principal(u), cid, csr_pem.encode())
        return download(f"{svc._cert(cid)['name']}-device.fullchain.pem", leaf.rstrip(b"\n") + b"\n" + chain, "application/x-pem-file", [])

    # ---- API (token auth like the rest of /api)
    @app.post("/api/certs/{cid}/export")
    async def api_export(request: Request, cid: int, u=Depends(user)):
        j = await request.json()
        return download(*run(ex.export, svc.principal(u), cid, j.get("format", "fullchain"), j.get("password", ""), bool(j.get("legacy")), j.get("version")))

    @app.post("/api/certs/{cid}/csr")
    def api_csr(cid: int, u=Depends(user)):
        return {"csr": run(ex.generate_csr, svc.principal(u), cid).decode()}

    @app.post("/api/certs/{cid}/import-signed")
    async def api_import(request: Request, cid: int, u=Depends(user)):
        j = await request.json()
        return {"version": run(ex.import_signed, svc.principal(u), cid, j["cert_pem"].encode(), (j.get("chain_pem") or "").encode())}

    @app.post("/api/certs/{cid}/sign-csr")
    async def api_sign(request: Request, cid: int, u=Depends(user)):
        j = await request.json()
        leaf, chain = run(ex.sign_device_csr, svc.principal(u), cid, j["csr_pem"].encode())
        return JSONResponse({"cert_pem": leaf.decode(), "chain_pem": chain.decode()})

    @app.get("/api/export/instructions")
    def api_instr(u=Depends(user)):
        return {k: {"format": f, "steps": t} for k, (f, t) in INSTRUCTIONS.items()}

    @app.get("/export-all")
    def export_all_page(request: Request, u=Depends(user)):
        return page(request, "export_all.html", fips=fips_strict(svc), policy=svc.setting("key_export", "allow"),
                    me=svc.principal(u))

    @app.post("/export-all")
    def export_all_post(request: Request, csrf: str = Form(""), mode: str = Form("password"),
                        password: str = Form(""), recipient: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        kw = {"password": password} if mode != "pubkey" else {"recipient": recipient.strip()}
        fname, data, mime, _ = run(ex.export_all, svc.principal(u), **kw)
        return download(fname, data, mime, [])

    @app.post("/api/export-all")
    async def api_export_all(request: Request, u=Depends(user)):
        j = await request.json()
        fname, data, mime, manifest = run(ex.export_all, svc.principal(u),
                                          password=j.get("password", ""), recipient=j.get("recipient", ""))
        r = download(fname, data, mime, [])
        r.headers["X-ACR-Exported"] = str(manifest["count"])
        r.headers["X-ACR-Skipped"] = str(manifest["skipped_count"])
        return r
