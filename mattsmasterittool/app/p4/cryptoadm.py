"""Crypto & keys admin page (global administrators): FIPS status and self-test (B-07), FIPS-strict switch, vault cipher (CR-03),
master-key ring status, rotation / migration with progress and history, purge of retired keys, key escrow export / import (CR-02),
and the algorithm inventory. Every change needs password re-entry and is audited."""
from __future__ import annotations
import threading, time
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import Response, JSONResponse
from ..db import q, checkpw
from ..main import user, render, audit
from ..main_p2 import go, setting
from .. import fips, keyvault

router = APIRouter()
SCHEMA = keyvault.SCHEMA
PAGE = "/admin/crypto"

def _admin(u):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrators only")

def _reauth(u, password, what):
    row = q("SELECT pw_hash FROM users WHERE id=?", (u["id"],), one=True)
    if not row or not checkpw(password or "", row["pw_hash"] or ""):
        audit(u, f"crypto: {what} refused (password re-entry failed)"); raise HTTPException(403, "Password re-entry failed")

def _inv_rows():
    ring = keyvault.load(); states = {k["id"]: ("primary" if k["id"] == ring["primary"] else k.get("state", "retired")) for k in ring["keys"]}
    rows = [{"format": f, "kid": kid or "(no key here)", "state": states.get(kid, "missing"), "n": n} for (f, kid), n in keyvault.inventory().items()]
    return sorted(rows, key=lambda r: (r["kid"], r["format"]))

@router.get(PAGE)
def page(request: Request, u=Depends(user)):
    _admin(u)
    return render(request, "crypto.html", u, msg=request.query_params.get("msg"), det=fips.detect(), pol=fips.policy_summary(), st=keyvault.status(),
                  inv=_inv_rows(), rot=keyvault.rotations(10), tests=fips.self_test(), algos=fips.inventory(), cipher=setting("vault_cipher", "auto") or "auto", pwt=setting("password_hash", "auto") or "auto", bkc=setting("backup_cipher", "auto") or "auto",
                  busy=keyvault._ROT.locked())

@router.get(PAGE + "/status.json")
def status_json(u=Depends(user)):
    """Machine-readable FIPS / key status (no key material)."""
    _admin(u); t = fips.self_test()
    return JSONResponse({"fips": fips.detect(), "policy": fips.policy_summary(), "keys": keyvault.status(), "self_test": [{"name": n, "ok": o, "detail": d} for n, o, d in t],
                         "self_test_ok": all(o for _, o, _ in t), "secrets": _inv_rows()})

@router.post(PAGE + "/policy")
def policy(u=Depends(user), password: str = Form(""), strict: str = Form(""), cipher: str = Form("auto"), pwhash_t: str = Form("auto"), backup_cipher: str = Form("auto")):
    _admin(u); _reauth(u, password, "policy change")
    on = strict == "1"
    if cipher not in ("auto", "aesgcm", "fernet"): return go(PAGE, "Unknown vault cipher")
    if on and cipher == "fernet": return go(PAGE, "FIPS-strict needs the AES-256-GCM vault cipher (choose auto or aesgcm)")
    if pwhash_t not in ("auto", "pbkdf2", "bcrypt"): return go(PAGE, "Unknown password hash")
    if on and pwhash_t == "bcrypt": return go(PAGE, "FIPS-strict needs PBKDF2-SHA256 password hashing (choose auto or pbkdf2)")
    if backup_cipher not in ("auto", "legacy"): return go(PAGE, "Unknown backup cipher")
    if on and backup_cipher == "legacy": return go(PAGE, "FIPS-strict needs the PBKDF2 + AES-256-GCM backup format (choose auto)")
    from .. import pwhash
    from . import selfbackup
    fips.set_strict(on); keyvault.set_write_format(cipher); pwhash.set_target(pwhash_t); selfbackup.set_cipher(backup_cipher)
    audit(u, f"crypto: FIPS-strict {'ON' if on else 'off'}, vault cipher {cipher}, password hash {pwhash_t}, backup cipher {backup_cipher}")
    return go(PAGE, f"Saved. FIPS-strict {'on' if on else 'off'}; new secrets are written as {keyvault.write_format()}, new password hashes as {pwhash.target()}, new backups as {selfbackup.cipher_mode()}. Run a migration to convert existing secrets; password hashes convert as users sign in.")

def _bg(rid):
    try: keyvault.run(rid)
    except Exception: pass

@router.post(PAGE + "/rotate")
def rotate(u=Depends(user), password: str = Form(""), confirm: str = Form(""), kind: str = Form("rotate")):
    _admin(u); _reauth(u, password, kind)
    if kind not in ("rotate", "migrate"): raise HTTPException(400)
    if kind == "rotate" and confirm != "ROTATE": return go(PAGE, "Type ROTATE to confirm")
    if keyvault._ROT.locked(): return go(PAGE, "A rotation is already running")
    rid = keyvault.start(kind, u["username"])
    audit(u, f"crypto: key {kind} #{rid} started (new primary {keyvault.load()['primary']}, format {keyvault.write_format()})")
    threading.Thread(target=_bg, args=(rid,), daemon=True, name=f"mmit-key-{kind}-{rid}").start()
    return go(PAGE, f"{'Rotation' if kind == 'rotate' else 'Migration'} #{rid} started. Export a new key escrow when it finishes.")

@router.post(PAGE + "/purge")
def purge(u=Depends(user), password: str = Form(""), confirm: str = Form("")):
    _admin(u); _reauth(u, password, "purge retired keys")
    if confirm != "PURGE": return go(PAGE, "Type PURGE to confirm")
    try: gone = keyvault.purge_retired(u["username"])
    except ValueError as e: audit(u, f"crypto: purge refused: {e}"); return go(PAGE, f"Purge refused: {e}")
    audit(u, f"crypto: retired keys purged: {', '.join(gone) or 'none'} (backups made before need the escrow to restore)")
    return go(PAGE, f"Purged {len(gone)} retired key(s). Older backups now need an escrow file that contains them.")

@router.post(PAGE + "/escrow/export")
def escrow_export(u=Depends(user), password: str = Form(""), passphrase: str = Form(""), passphrase2: str = Form("")):
    _admin(u); _reauth(u, password, "escrow export")
    if passphrase != passphrase2: return go(PAGE, "Escrow passphrases do not match")
    try:
        from .. import cloud
        sb = setting("sb_pass_enc", "")
        if sb and cloud.dec(sb).get("p") == passphrase: return go(PAGE, "Use a different passphrase from the backup passphrase (the escrow must not open with the same secret)")
    except Exception: pass
    try: data = keyvault.export_escrow(passphrase)
    except ValueError as e: return go(PAGE, str(e))
    audit(u, f"crypto: key escrow EXPORTED (keys {', '.join(k['id'] for k in keyvault.load()['keys'])})")
    name = "mmit-key-escrow-" + time.strftime("%Y%m%d-%H%M%S") + ".mmitkey"
    return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}"})

@router.post(PAGE + "/escrow/import")
async def escrow_import(u=Depends(user), password: str = Form(""), passphrase: str = Form(""), file: UploadFile = File(...)):
    _admin(u); _reauth(u, password, "escrow import")
    from ..security import read_upload_limited
    try: added = keyvault.import_escrow(await read_upload_limited(file, max_bytes=1 << 20), passphrase)
    except ValueError as e: audit(u, f"crypto: escrow import refused: {e}"); return go(PAGE, f"Import refused: {e}")
    audit(u, f"crypto: key escrow imported, added {', '.join(added) or 'nothing new'} (decrypt-only)")
    return go(PAGE, f"Imported {len(added)} key(s) as decrypt-only." + (" Run a migration to move their secrets to the primary key." if added else ""))
