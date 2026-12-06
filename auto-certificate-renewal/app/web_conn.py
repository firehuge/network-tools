"""Device connection methods: save and test API / SSH / WinRM separately, and "Retrieve API token".

Secrets are write-only: forms never echo them, audit entries carry field names only, and a wizard-retrieved token stays
on the server (a short-lived handle is all the browser sees)."""
from __future__ import annotations

import json
import secrets
import threading
import time

from fastapi import Depends, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse

from . import audit, connections as conn
from . import inventory as inv
from .adapters import REGISTRY, get as get_adapter
from .reports import redact

TOKEN_TTL = 900
_cache: dict[str, tuple[str, float, str]] = {}      # handle -> (api_key, expires, user)
_lock = threading.Lock()


def take_token(handle: str, user: str) -> str | None:
    """Pop a wizard token (one use, same user, not expired)."""
    with _lock:
        now = time.time()
        for h in [h for h, v in _cache.items() if v[1] < now]:
            _cache.pop(h, None)
        v = _cache.get(handle or "")
        if not v or v[2] != str(user):
            return None
        _cache.pop(handle, None)
        return v[0]


def peek_token(handle: str, user: str) -> str | None:
    with _lock:
        v = _cache.get(handle or "")
        return v[0] if v and v[2] == str(user) and v[1] > time.time() else None


def _put(api_key: str, user: str) -> str:
    h = secrets.token_urlsafe(18)
    with _lock:
        _cache[h] = (api_key, time.time() + TOKEN_TTL, str(user))
    return h


def _run_timed(fn, seconds=30):
    res = {}

    def go():
        try:
            res["ok"] = fn()
        except Exception as e:
            res["error"] = e
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(seconds)
    if "error" in res:
        raise res["error"]
    if "ok" not in res:
        raise TimeoutError(f"no answer after {seconds} seconds")
    return res["ok"]


def register(app, svc, page, user, csrf_ok, guard):
    db = svc.db

    def dev(did):
        d = svc._device(did)
        cls = REGISTRY.get(d["kind"])
        return d, cls, conn.spec(d["kind"], cls.cap.creds if cls else ())

    def stored(d) -> dict:
        return svc.vault.open_json(d["creds_enc"]) if d.get("creds_enc") else {}

    def method_of(sp, method):
        m = {"api": sp.api, "ssh": sp.ssh, "winrm": sp.winrm}.get(method)
        if not m or m.status == conn.UNUSED:
            raise HTTPException(404, "this device does not use that connection method")
        return m

    @app.post("/devices/{did}/connection/{method}")
    async def conn_save(request: Request, did: int, method: str, u=Depends(user)):
        form = dict(await request.form())
        csrf_ok(request, form.get("csrf", ""))
        d, cls, sp = dev(did)
        guard(u, "edit", {d.get("team")})
        m = method_of(sp, method)
        creds = stored(d)
        set_, cleared = [], []
        for key in m.creds:
            v = form.get("cred_" + key)
            if isinstance(v, str) and v.strip():
                creds[key] = v.strip() if key not in ("password", "ssh_password", "enable_password") else v
                set_.append(key)
            elif form.get("clear_" + key) == "1" and key in creds:
                creds.pop(key)
                cleared.append(key)
        port = (form.get("port") or "").strip()
        if port and not (port.isdigit() and 0 < int(port) < 65536):
            raise HTTPException(400, "The port must be a number between 1 and 65535.")
        if set_ or cleared:
            db.ex("UPDATE devices SET creds_enc=? WHERE id=?", (svc.vault.seal_json(creds) if creds else None, did))
        changes = {}
        if port:
            if method == "ssh" and sp.api.status != conn.UNUSED:
                svc.set_device_settings(did, {"ssh_port": int(port)}, actor=u)
            elif int(port) != (d.get("port") or 0):
                db.ex("UPDATE devices SET port=? WHERE id=?", (int(port), did))
                changes["port"] = int(port)
        if method == "api" and form.get("api_user") is not None and d["kind"] == "fortigate":
            au = form.get("api_user", "").strip()[:35]
            svc.set_device_settings(did, {"api_user": au or None}, actor=u)
        audit.record(db, u, "device.connection", d["name"], {"method": method, "set": sorted(set_), "cleared": sorted(cleared), **changes})
        return RedirectResponse(f"/devices/{did}?msg=saved#connection", 303)

    @app.post("/devices/{did}/connection/{method}/test")
    async def conn_test(request: Request, did: int, method: str, csrf: str = Form(""), u=Depends(user)):
        """API / WinRM / SSH-first devices: the adapter's read-only preflight. Optional SSH on an API device: SSH login only."""
        csrf_ok(request, csrf)
        d, cls, sp = dev(did)
        guard(u, "edit", {d.get("team")})
        method_of(sp, method)
        creds, s = stored(d), json.loads(d["settings"] or "{}")
        try:
            if method == "ssh" and sp.api.status != conn.UNUSED and sp.ssh.creds and sp.ssh.creds[0].startswith("ssh_"):
                from .adapters.sshcli import SSH

                def go():
                    with SSH(d["host"], int(s.get("ssh_port") or 22), creds.get("ssh_username", ""), creds.get("ssh_password") or None,
                             creds.get("ssh_private_key") or None, s.get("host_key_sha256", ""), timeout=15, log=lambda m: None):
                        return {}
                ident = await run_in_threadpool(_run_timed, go, 25)
                msg = "SSH login works."
            else:
                a = get_adapter(d["kind"])
                ident = await run_in_threadpool(_run_timed, lambda: a(d["host"], d["port"], creds, s, False, lambda m: None).preflight(), 30) or {}
                name = " ".join(str(ident.get(k)) for k in ("hostname", "model", "version") if ident.get(k))
                msg = f"Connected over {method.upper()}{(': ' + name) if name else ''}."
            audit.record(db, u, "device.connection.test", d["name"], {"method": method, "ok": True})
            return JSONResponse({"ok": True, "message": msg})
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            audit.record(db, u, "device.connection.test", d["name"], {"method": method, "ok": False})
            return JSONResponse({"ok": False, "message": inv.friendly_error(err), "detail": redact(err)[:400]})

    def _retrieve(kind, host, port, username, password, settings, ssh_port=None):
        return conn.retrieve_token(kind, host, port, username, password, settings, {"port": ssh_port} if ssh_port else None)

    @app.post("/devices/{did}/token")
    async def device_token(request: Request, did: int, csrf: str = Form(""), username: str = Form(""), password: str = Form(""),
                           keep_password: str = Form(""), api_user: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        d, cls, sp = dev(did)
        guard(u, "edit", {d.get("team")})
        if not sp.token:
            return JSONResponse({"ok": False, "message": sp.no_token or "This device type cannot hand out a token.", "guide": sp.guide})
        if not username.strip() or not password:
            return JSONResponse({"ok": False, "message": "Type the username and password once. ACR uses them to ask the device for a token."})
        s = json.loads(d["settings"] or "{}")
        if api_user.strip():
            s["api_user"] = api_user.strip()
        try:
            r = await run_in_threadpool(_retrieve, d["kind"], d["host"], d["port"], username.strip(), password, s, s.get("ssh_port"))
        except conn.TokenError as e:
            audit.record(db, u, "device.token", d["name"], {"ok": False})
            return JSONResponse({"ok": False, "message": str(e), "guide": sp.guide})
        except Exception as e:
            audit.record(db, u, "device.token", d["name"], {"ok": False})
            return JSONResponse({"ok": False, "message": inv.friendly_error(f"{type(e).__name__}: {e}"), "guide": sp.guide})
        kept = []
        if r.get("stored") and r.get("api_key"):
            creds = stored(d)
            creds["api_key"] = r["api_key"]
            if keep_password == "1":
                key_u, key_p = ("ssh_username", "ssh_password") if d["kind"] == "fortigate" else ("username", "password")
                creds[key_u], creds[key_p] = username.strip(), password
                kept = [key_u, key_p]
            db.ex("UPDATE devices SET creds_enc=? WHERE id=?", (svc.vault.seal_json(creds), did))
            if api_user.strip():
                svc.set_device_settings(did, {"api_user": api_user.strip()}, actor=u)
        audit.record(db, u, "device.token", d["name"], {"ok": True, "stored": bool(r.get("stored")), "kept": kept})
        msg = r["message"] + (" It is saved encrypted; the password was not kept." if r.get("stored") and not kept else
                              " It is saved encrypted, and so are the username and password." if kept else "")
        return JSONResponse({"ok": True, "message": msg, "stored": bool(r.get("stored"))})

    @app.post("/devices/token")
    async def wizard_token(request: Request, csrf: str = Form(""), kind: str = Form(...), host: str = Form(...), port: str = Form(""),
                           username: str = Form(""), password: str = Form(""), api_user: str = Form(""), cred_ssh_username: str = Form(""),
                           cred_ssh_password: str = Form(""), settings: str = Form("{}"), u=Depends(user)):
        """Add-device wizard: get a token before the device exists. The key stays on the server behind a 15-minute handle."""
        csrf_ok(request, csrf)
        guard(u, "edit")
        cls = REGISTRY.get(kind)
        sp = conn.spec(kind, cls.cap.creds if cls else ())
        if not sp.token:
            return JSONResponse({"ok": False, "message": sp.no_token or "This device type cannot hand out a token.", "guide": sp.guide})
        if kind == "fortigate":
            username, password = cred_ssh_username or username, cred_ssh_password or password
        if not host.strip() or not username.strip() or not password:
            return JSONResponse({"ok": False, "message": "Fill in the address (step 2) and the username and password first."})
        try:
            s = json.loads(settings or "{}")
            p = int(port) if port.strip() else None
        except (ValueError, json.JSONDecodeError):
            return JSONResponse({"ok": False, "message": "The port or advanced settings are not in the right format."})
        if api_user.strip():
            s["api_user"] = api_user.strip()
        try:
            r = await run_in_threadpool(_retrieve, kind, host.strip(), p, username.strip(), password, s)
        except conn.TokenError as e:
            audit.record(db, u, "device.token", host.strip()[:120], {"kind": kind, "ok": False, "wizard": True})
            return JSONResponse({"ok": False, "message": str(e), "guide": sp.guide})
        except Exception as e:
            audit.record(db, u, "device.token", host.strip()[:120], {"kind": kind, "ok": False, "wizard": True})
            return JSONResponse({"ok": False, "message": inv.friendly_error(f"{type(e).__name__}: {e}"), "guide": sp.guide})
        audit.record(db, u, "device.token", host.strip()[:120], {"kind": kind, "ok": True, "stored": bool(r.get("stored")), "wizard": True})
        out = {"ok": True, "message": r["message"], "stored": bool(r.get("stored"))}
        if r.get("stored") and r.get("api_key"):
            out["handle"] = _put(r["api_key"], u)
            out["message"] += " It will be saved encrypted with the device."
        return JSONResponse(out)
