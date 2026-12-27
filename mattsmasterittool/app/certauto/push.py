from cryptography.hazmat.primitives import serialization
import hashlib
"""Push and 1-click rotate a signed certificate on a device through a vendored ACR adapter, verify it, and roll it back.

Supports both:
- push(): import-only (installs mmit-* cert object without binding any service profile)
- rotate(): 1-click full rotation (install -> bind to mgmt/VIP/IPsec/SSL-TLS profile -> commit -> readback + optional
  live TLS handshake SHA-256 verification -> automatic atomic rollback to the previous binding on mismatch).

Objects MMIT creates are named mmit-*; rollback restores the previous binding (if rotate() bound one), then removes only
the mmit-* object it pushed and any CA objects this push itself created (recorded before the import)."""
import re
import socket
import ssl
import time
from xml.sax.saxutils import quoteattr

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .acr import adapters
from .acr.certs import Bundle

NAME_RE = re.compile(r"^mmit-[a-z0-9][a-z0-9-]{0,57}$")
SUPPORTED_KINDS = ("panos", "fortigate", "f5", "pfsense", "cisco-iosxe", "simulated")


class PushError(Exception):
    pass


def make(kind, host, port, creds, settings=None, verify_tls=False, log=None):
    a = adapters.get(kind)(host, port, creds or {}, dict(settings or {}), verify_tls, log=log or (lambda *x, **k: None))
    a.prefix = "mmit"   # guard_name(): remove() only touches mmit-* objects
    return a


def _panos_entry(a, name, running):
    root = a._api({"type": "config", "action": "show" if running else "get", "xpath": f"{a.base}/certificate/entry[@name={quoteattr(name)}]"}, check=False)
    return root.find(".//entry")


def readback(a, kind, name, sha256=None, bundle=None):
    """{'candidate': bool, 'running': bool, 'candidate_present': bool, 'running_present': bool, ...} for object 'name'."""
    if kind == "panos":
        out = {}
        for k, running in (("candidate", False), ("running", True)):
            e = _panos_entry(a, name, running)
            pem = (e.findtext("public-key") if e is not None else "") or ""
            fp = ""
            if "BEGIN CERTIFICATE" in pem:
                fp = x509.load_pem_x509_certificate(pem.encode()).fingerprint(hashes.SHA256()).hex()
            out[k] = bool(fp) and (sha256 is None or fp == sha256) and e.find("private-key") is not None
            out[k + "_sha256"] = fp
            out[k + "_present"] = e is not None
        return out
    if kind == "fortigate":
        pem = a._download(name)
        fp = x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() if pem else ""
        ok = bool(fp) and (sha256 is None or fp == sha256)
        return {"candidate": ok, "running": ok, "candidate_sha256": fp, "running_sha256": fp, "candidate_present": bool(pem), "running_present": bool(pem)}
    if kind == "f5":
        r = a._c().get(f"/mgmt/tm/sys/crypto/cert/~{a.part}~{name}")
        present = r.status_code == 200
        fp = (r.json().get("fingerprint") or "").replace("SHA256/", "").replace(":", "").lower() if present else ""
        k = a._c().get(f"/mgmt/tm/sys/crypto/key/~{a.part}~{name}") if present else None
        has_key = bool(k is not None and k.status_code == 200)
        ok = present and has_key and (sha256 is None or fp == sha256)
        return {"candidate": ok, "running": ok, "candidate_sha256": fp, "running_sha256": fp, "candidate_present": present, "running_present": present}
    if kind == "pfsense":
        ref, pem = a._get(name)
        fp = x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() if pem else ""
        ok = bool(fp) and (sha256 is None or fp == sha256)
        return {"candidate": ok, "running": ok, "candidate_sha256": fp, "running_sha256": fp, "candidate_present": bool(ref), "running_present": bool(ref)}
    if kind == "cisco-iosxe":
        fps = a._tp_cert_fps(name)
        present = bool(fps)
        if bundle is not None:
            sha1 = hashlib.sha1(bundle.cert.public_bytes(serialization.Encoding.DER), usedforsecurity=False).hexdigest()
            ok = sha1 in fps
        else:
            ok = present
        return {"candidate": ok, "running": ok, "candidate_sha256": sha256 or "", "running_sha256": sha256 or "", "candidate_present": present, "running_present": present}
    st = getattr(a, "st", None)
    if st is not None:   # simulated device
        pem = st["objects"].get(name)
        fp = x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() if pem else ""
        ok = bool(fp) and (sha256 is None or fp == sha256)
        return {"candidate": ok, "running": ok, "candidate_sha256": fp, "running_sha256": fp, "candidate_present": bool(pem), "running_present": bool(pem)}
    if kind in ("ssh-files", "nginx", "apache"):
        p = a._s("cert_path") or a._s("fullchain_path")
        pem = a._read(p) if p else ""
        fp = ""
        if "BEGIN CERTIFICATE" in pem:
                fp = x509.load_pem_x509_certificate(pem.encode()).fingerprint(hashes.SHA256()).hex()
        ok = bool(fp) and (sha256 is None or fp == sha256)
        return {"candidate": ok, "running": ok, "candidate_sha256": fp, "running_sha256": fp, "candidate_present": bool(fp), "running_present": bool(fp)}
    raise PushError(f"read-back is not implemented for {kind} in MMIT yet")


def verify_live_tls(host: str, port: int, expected_sha256: str, sni: str | None = None, timeout: float = 6.0, retries: int = 3) -> dict:
    """Connect over TLS to host:port and verify the served leaf certificate's SHA-256 matches expected_sha256."""
    want = (expected_sha256 or "").strip().lower().replace(":", "")
    last_err = ""
    for attempt in range(max(1, int(retries))):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, int(port)), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni or host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    if not der:
                        last_err = "peer presented no certificate"
                    else:
                        cert = x509.load_der_x509_certificate(der)
                        got = cert.fingerprint(hashes.SHA256()).hex()
                        if got == want:
                            return {"ok": True, "got_sha256": got, "subject": cert.subject.rfc4514_string(), "attempts": attempt + 1}
                        last_err = f"fingerprint mismatch (got {got[:16]}..., want {want[:16]}...)"
        except Exception as e:
            last_err = f"{type(e).__name__}: {str(e)[:160]}"
        if attempt + 1 < retries:
            time.sleep(1.0)
    return {"ok": False, "got_sha256": "", "error": last_err, "attempts": max(1, int(retries))}


def _pending(a, kind):
    if kind != "panos" or a.settings.get("admin"):
        return None
    return set(x for x in a.pending_admins() if x)


def _learn_admin(a, kind, before):
    """API-key connections have no username: the admin whose candidate changes appeared with our edit is the key's admin,
    so the partial commit still covers only MMIT's own change (never another admin's pending work)."""
    if before is None:
        return
    new = set(x for x in a.pending_admins() if x) - before
    if len(new) != 1:
        raise PushError("could not tell which PAN-OS admin this API key belongs to (other admins have pending changes); "
                        "set a username on the saved connection so MMIT can commit only its own change")
    a.settings["admin"] = new.pop()


def _ca_names(a, kind, bundle):
    if kind != "panos":
        return []
    return [a._ca_name(ca) for ca in bundle.chain]


def push(a, kind, bundle, note):
    """Import-only push -> result dict. Refuses to overwrite an existing object. Auto-rolls back on read-back mismatch."""
    return rotate(a, kind, bundle, binding=None, note=note)


def rotate(a, kind, bundle, binding, note, verify_host=None, verify_port=None, verify_sni=None):
    """1-click full certificate rotation: preflight -> install -> bind (optional) -> commit -> readback + live TLS check.

    If binding is None, behaves as an import-only push. If read-back or live TLS SHA-256 verification fails, MMIT
    automatically restores the previous binding (if bound), commits, and removes the mmit-* certificate object."""
    if not NAME_RE.match(bundle.name):
        raise PushError("device object name must look like mmit-<letters-digits-dashes> (60 characters max)")
    ident = a.preflight()
    rb0 = readback(a, kind, bundle.name, bundle=bundle)
    if kind not in ("ssh-files", "nginx", "apache") and (rb0.get("candidate_present") or rb0.get("running_present")):
        raise PushError(f"'{bundle.name}' already exists on the device; MMIT never overwrites an object. Pick a new name.")
    cas = _ca_names(a, kind, bundle)
    pre = [n for n in cas if (_panos_entry(a, n, False) is not None)] if kind == "panos" else []
    prev = {"object_existed": False, "binding": binding or None, "prev_binding": None, "pre_existing_cas": pre, "created_cas": [n for n in cas if n not in pre]}
    before = _pending(a, kind)
    a.install(bundle)
    try:
        if binding:
            prev["prev_binding"] = a.bind(bundle.name, binding)
        _learn_admin(a, kind, before)
    except Exception:
        # Attempt best-effort candidate cleanup on bind/admin failure before propagating
        try:
            if binding and prev.get("prev_binding") is not None and hasattr(a, "rollback"):
                a.rollback(prev["prev_binding"], binding)
        except Exception:
            pass
        try:
            a.remove(bundle.name)
        except Exception:
            pass
        raise
    prev["admin"] = a.settings.get("admin")
    if kind in ("ssh-files", "nginx", "apache"):
        prev["binding"] = a.bind(bundle.name, "files")
        prev["prev_sha256"] = rb0.get("running_sha256", "")
    else:
        a.commit(note)
    rb = readback(a, kind, bundle.name, bundle.sha256, bundle=bundle)
    tls_check = None
    if verify_host and verify_port:
        tls_check = verify_live_tls(verify_host, int(verify_port), bundle.sha256, sni=verify_sni)
    verified = bool(rb["candidate"] and rb["running"]) and (tls_check is None or bool(tls_check["ok"]))
    res = {
        "identity": {k: ident.get(k) for k in ("hostname", "model", "version", "operational_mode", "fips_cc") if k in ident},
        "object": bundle.name,
        "sha256": bundle.sha256,
        "binding": binding or None,
        "previous": prev,
        "readback": rb,
        "tls_verify": tls_check,
        "verified": verified,
    }
    if not res["verified"]:
        reason = "live TLS verification failed" if (tls_check and not tls_check["ok"]) else "read-back mismatch"
        res["auto_rollback"] = rollback(a, kind, bundle.name, prev, f"{note} (auto-rollback: {reason})")
    return res


def rollback(a, kind, name, prev, note):
    """Restore previous service binding (if rotate() bound one), then remove the mmit-* cert object and created CAs."""
    if not NAME_RE.match(name):
        raise PushError("refusing to remove an object MMIT did not create")
    prev = prev or {}
    if kind == "panos" and not a.settings.get("admin") and prev.get("admin"):
        a.settings["admin"] = prev["admin"]
    before = _pending(a, kind)
    rebound = False
    if kind in ("ssh-files", "nginx", "apache"):
        a.rollback(prev.get("binding") or "files.acr-prev", "files")
        rebound = True
    else:
        if prev.get("binding") and prev.get("prev_binding") is not None:
            if hasattr(a, "rollback"):
                a.rollback(prev["prev_binding"], prev["binding"])
            else:
                a.bind(prev["prev_binding"], prev["binding"])
                a.commit(note + " (restore binding)")
            rebound = True
        a.remove(name)
        for ca in prev.get("created_cas") or []:
            if kind == "panos" and re.match(r"^acr-ca-[0-9a-f]{12}$", ca):
                a._api({"type": "config", "action": "delete", "xpath": f"{a.base}/certificate/entry[@name={quoteattr(ca)}]"}, check=False)
        _learn_admin(a, kind, before)
        a.commit(note)
    rb = readback(a, kind, name)
    left = []
    if kind == "panos":
        left = [ca for ca in prev.get("created_cas") or [] if _panos_entry(a, ca, True) is not None or _panos_entry(a, ca, False) is not None]
    if kind in ("ssh-files", "nginx", "apache"):
        prev_sha = prev.get("prev_sha256") or ""
        gone = (rb.get("running_sha256") == prev_sha) if prev_sha else True
    else:
        gone = not rb.get("candidate_present") and not rb.get("running_present") and not left
    return {"removed": name, "rebound": rebound, "removed_cas": prev.get("created_cas") or [], "readback": rb, "leftover_cas": left, "verified_gone": gone}


def bundle(name, cert_pem, chain_pem, key_pem):
    return Bundle(name=name, cert_pem=cert_pem, chain_pem=chain_pem or b"", key_pem=key_pem)
