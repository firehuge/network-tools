"""Push one signed certificate to a device through a vendored ACR adapter, read it back, and roll it back.

Import only: MMIT does not bind the certificate to any SSL/TLS service profile (management, GlobalProtect...) from here,
so a push can never change how the device's management UI is served. Objects MMIT creates are named mmit-*; rollback only
removes the mmit-* object it pushed and CA objects that this push itself created (recorded before the import)."""
import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr

from cryptography.hazmat.primitives import hashes

from .acr import adapters
from .acr.certs import Bundle

NAME_RE = re.compile(r"^mmit-[a-z0-9][a-z0-9-]{0,57}$")


class PushError(Exception):
    pass


def make(kind, host, port, creds, settings=None, verify_tls=False, log=None):
    a = adapters.get(kind)(host, port, creds or {}, dict(settings or {}), verify_tls, log=log or (lambda *x, **k: None))
    a.prefix = "mmit"   # guard_name(): remove() only touches mmit-* objects
    return a


def _panos_entry(a, name, running):
    root = a._api({"type": "config", "action": "show" if running else "get", "xpath": f"{a.base}/certificate/entry[@name={quoteattr(name)}]"}, check=False)
    return root.find(".//entry")


def readback(a, kind, name, sha256=None):
    """{'candidate': bool, 'running': bool, 'sha256': str} for object 'name' (running = active config where it differs)."""
    if kind == "panos":
        out = {}
        for k, running in (("candidate", False), ("running", True)):
            e = _panos_entry(a, name, running)
            pem = (e.findtext("public-key") if e is not None else "") or ""
            fp = ""
            if "BEGIN CERTIFICATE" in pem:
                from cryptography import x509
                fp = x509.load_pem_x509_certificate(pem.encode()).fingerprint(hashes.SHA256()).hex()
            out[k] = bool(fp) and (sha256 is None or fp == sha256) and e.find("private-key") is not None
            out[k + "_sha256"] = fp
            out[k + "_present"] = e is not None
        return out
    st = getattr(a, "st", None)
    if st is not None:   # simulated device
        from cryptography import x509
        pem = st["objects"].get(name)
        fp = x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() if pem else ""
        ok = bool(fp) and (sha256 is None or fp == sha256)
        return {"candidate": ok, "running": ok, "candidate_sha256": fp, "running_sha256": fp, "candidate_present": bool(pem), "running_present": bool(pem)}
    raise PushError(f"read-back is not implemented for {kind} in MMIT yet")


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
    """-> result dict. Refuses to overwrite an existing object. Auto-rolls back if the read-back does not match."""
    if not NAME_RE.match(bundle.name):
        raise PushError("device object name must look like mmit-<letters-digits-dashes> (60 characters max)")
    ident = a.preflight()
    rb0 = readback(a, kind, bundle.name)
    if rb0.get("candidate_present") or rb0.get("running_present"):
        raise PushError(f"'{bundle.name}' already exists on the device; MMIT never overwrites an object. Pick a new name.")
    cas = _ca_names(a, kind, bundle)
    pre = [n for n in cas if (_panos_entry(a, n, False) is not None)] if kind == "panos" else []
    prev = {"object_existed": False, "binding": None, "pre_existing_cas": pre, "created_cas": [n for n in cas if n not in pre]}
    before = _pending(a, kind)
    a.install(bundle)
    try:
        _learn_admin(a, kind, before)
    except PushError:
        a.remove(bundle.name)   # candidate only; nothing was committed
        raise
    prev["admin"] = a.settings.get("admin")
    a.commit(note)
    rb = readback(a, kind, bundle.name, bundle.sha256)
    res = {"identity": {k: ident.get(k) for k in ("hostname", "model", "version", "operational_mode", "fips_cc") if k in ident},
           "object": bundle.name, "sha256": bundle.sha256, "previous": prev, "readback": rb, "verified": bool(rb["candidate"] and rb["running"])}
    if not res["verified"]:
        res["auto_rollback"] = rollback(a, kind, bundle.name, prev, note + " (auto-rollback: read-back mismatch)")
    return res


def rollback(a, kind, name, prev, note):
    if not NAME_RE.match(name):
        raise PushError("refusing to remove an object MMIT did not create")
    if kind == "panos" and not a.settings.get("admin") and (prev or {}).get("admin"):
        a.settings["admin"] = prev["admin"]
    before = _pending(a, kind)
    a.remove(name)
    for ca in (prev or {}).get("created_cas") or []:
        if kind == "panos" and re.match(r"^acr-ca-[0-9a-f]{12}$", ca):
            a._api({"type": "config", "action": "delete", "xpath": f"{a.base}/certificate/entry[@name={quoteattr(ca)}]"}, check=False)
    _learn_admin(a, kind, before)
    a.commit(note)
    rb = readback(a, kind, name)
    left = []
    if kind == "panos":
        left = [ca for ca in (prev or {}).get("created_cas") or [] if _panos_entry(a, ca, True) is not None or _panos_entry(a, ca, False) is not None]
    gone = not rb.get("candidate_present") and not rb.get("running_present") and not left
    return {"removed": name, "removed_cas": (prev or {}).get("created_cas") or [], "readback": rb, "leftover_cas": left, "verified_gone": gone}


def bundle(name, cert_pem, chain_pem, key_pem):
    return Bundle(name=name, cert_pem=cert_pem, chain_pem=chain_pem or b"", key_pem=key_pem)
