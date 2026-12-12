"""MMIT standalone certificate automation: encryption-level policy, live certificate inspection, read-only device
facts, staging. Built on ACR code vendored under app/certauto/acr (see VENDORED_FROM.md). Nothing here imports, calls or
shells out to an external Auto-Certificate-Renewal install; nothing runs on boot or on a schedule (every action is a click).
"""
import datetime as dt
import hashlib
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .acr import levels, cryptopolicy, fips_guidance
from .acr import certs as acrcerts
from .acr import adapters

VENDORED_ACR_VERSION = "1.0.1"
VENDORED_ACR_COMMIT = "9ce1ab44eb6a0a293a99e876a3633ece5fce125f"

# MMIT config-backup vendor key -> vendored adapter kind
VENDOR_KIND = {"cisco": "cisco-iosxe", "f5": "f5", "fortinet": "fortigate", "ftd": "ftd", "mikrotik": "mikrotik",
               "paloalto": "panos", "pfsense": "pfsense", "vyos": "vyos"}
VERDICT = {"yes": "PASS", "warn": "WARN", "no": "BLOCK", "unknown": "UNTESTED"}
PLAIN = {"PASS": "Safe to use on this device.",
         "WARN": "Usable, but read the note before you stage it.",
         "BLOCK": "MMIT will not stage or push this: the device would reject it, or it breaks policy. Pick a level marked PASS.",
         "UNTESTED": "Not lab-tested on this device type. MMIT asks you to confirm before staging, and expects the device may refuse it."}

# Device presets for the compatibility matrix (alphabetical by label).
PRESETS = sorted([
    ("Cisco IOS XE (C8000V 17.18)", {"kind": "cisco-iosxe", "version": "17.18.5"}),
    ("Cisco FTD 7.4 (FDM)", {"kind": "ftd", "version": "7.4.2"}),
    ("F5 BIG-IP 17.5", {"kind": "f5", "version": "17.5.1"}),
    ("FortiGate (FortiOS 7.4)", {"kind": "fortigate", "version": "7.4.9"}),
    ("FortiGate in FIPS-CC mode", {"kind": "fortigate", "version": "7.4.9", "fips_cc": True}),
    ("Linux / PEM files over SSH", {"kind": "ssh-files"}),
    ("MikroTik RouterOS 7", {"kind": "mikrotik", "version": "7.24"}),
    ("Palo Alto PAN-OS 11.x (e.g. PA-440)", {"kind": "panos", "version": "11.1.6"}),
    ("Palo Alto PAN-OS 12.1", {"kind": "panos", "version": "12.1.9"}),
    ("Palo Alto PAN-OS 12.1 FIPS-CC", {"kind": "panos", "version": "12.1.9", "fips_cc": True}),
    ("pfSense 2.9", {"kind": "pfsense", "version": "2.9.2"}),
    ("VyOS 2026", {"kind": "vyos", "version": "2026.11"}),
], key=lambda p: p[0].casefold())


def level_choices():
    return [(lid, lv.label) for lid, lv in levels.LEVELS.items()]


def flags(level_id):
    lv = levels.get(level_id)
    return {"security_bits": lv.security_bits, "fips_approved": lv.fips_approved, "fips_cc_classic": lv.fips_cc_classic,
            "cnsa": lv.cnsa or "", "pqc": lv.pqc, "policy": lv.policy}


def check(kind, level_id, version="", fips_cc=False, browser_facing=False, require_cnsa=""):
    """Plain-English pass/warn/block for putting a certificate of this level on this device (before anything changes)."""
    lv = levels.get(level_id)
    st, reason = levels.support(kind, level_id, {"version": version or "", "fips_cc": bool(fips_cc)}, bool(browser_facing))
    notes = []
    if lv.policy == "exception":
        notes.append("RSA-2048 is a 112-bit baseline allowed through 2030 (NIST SP 800-131A) only as a flagged exception; prefer ECDSA P-384 or RSA-3072+.")
        if st == "yes": st = "warn"
    if require_cnsa == "1.0" and lv.cnsa not in ("1.0", "2.0"):
        notes.append("Your policy asks for CNSA 1.0: use ECDSA P-384 or RSA-3072/4096 with SHA-384.")
        if st == "yes": st = "warn"
    if require_cnsa == "2.0" and lv.cnsa != "2.0":
        notes.append("CNSA 2.0 signatures are ML-DSA-87; classical levels are a transition step only.")
        if st == "yes": st = "warn"
    if fips_cc and lv.pqc and st != "no":
        st, reason = "no", (reason + " " if reason else "") + "Device is in FIPS-CC mode: validated stacks take only classical RSA/ECDSA with SHA-2."
    v = VERDICT[st]
    return {"level": lv.id, "label": lv.label, "status": st, "verdict": v, "reason": reason, "plain": PLAIN[v],
            "notes": notes, "flags": flags(lv.id), "kind": kind, "version": version or "", "fips_cc": bool(fips_cc)}


def matrix(level_ids=None):
    lids = level_ids or list(levels.LEVELS)
    return [{"label": name, "cells": [check(f["kind"], lid, f.get("version", ""), f.get("fips_cc", False)) for lid in lids]}
            for name, f in PRESETS]


def expiry_class(days):
    if days is None: return "unknown"
    if days < 0: return "expired"
    if days < 14: return "critical"
    if days < 30: return "warning"
    if days <= 60: return "renew-soon"
    return "ok"


def cert_level(c):
    """Closest encryption level id for a certificate (key family/size + signature hash), or None."""
    try:
        base = acrcerts.key_level(c.public_key())
    except Exception:
        return None
    try: h = (c.signature_hash_algorithm.name or "").lower()
    except Exception: h = ""
    cands = [lid for lid, lv in levels.LEVELS.items() if lid.startswith(base)]
    exact = [lid for lid in cands if levels.LEVELS[lid].hash == h]
    return (exact or [base if base in levels.LEVELS else (cands[0] if cands else None)])[0]


def _key_desc(pk):
    if hasattr(pk, "curve"): return f"ECDSA {pk.curve.name}"
    if hasattr(pk, "key_size"): return f"RSA-{pk.key_size}"
    return type(pk).__name__.replace("PublicKey", "").lstrip("_")


def describe(der, tls_version="", cipher=""):
    c = x509.load_der_x509_certificate(der)
    pem = c.public_bytes(serialization.Encoding.PEM)
    na = c.not_valid_after_utc
    days = (na - dt.datetime.now(dt.timezone.utc)).days
    lid = cert_level(c)
    lv = levels.LEVELS.get(lid) if lid else None
    try: sans = [str(n.value) for n in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound: sans = []
    try: sig = (c.signature_hash_algorithm.name or "").upper()
    except Exception: sig = ""
    findings = cryptopolicy.assess_cert(pem)
    fips_ready = bool(lv and lv.fips_cc_classic and sig not in ("SHA1", "MD5", "")) and not any(f.startswith("weak") for f in findings)
    cn = next((a.value for a in c.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)), c.subject.rfc4514_string())
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(), "cn": cn, "sans": sans,
            "serial": format(c.serial_number, "X"), "not_before": c.not_valid_before_utc.isoformat(timespec="seconds"),
            "not_after": na.isoformat(timespec="seconds"), "days_left": days, "expiry": expiry_class(days),
            "key": _key_desc(c.public_key()), "sig_hash": sig, "level": lid, "level_label": lv.label if lv else "",
            "fips_cc_ready": fips_ready, "cnsa": (lv.cnsa if lv else ""), "pqc": bool(lv and lv.pqc), "findings": findings,
            "self_signed": c.issuer == c.subject, "sha256": hashlib.sha256(der).hexdigest(), "tls_version": tls_version, "cipher": cipher}


def inspect(host, port=443, timeout=6, sni=None):
    """One read-only TLS handshake: read the served leaf and close. No port scanning, no data sent after the handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(port)), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=sni or host) as t:
        der = t.getpeercert(binary_form=True)
        ver, ciph = t.version() or "", (t.cipher() or ("",))[0]
    return describe(der, ver, ciph)


def preflight(kind, host, port, creds, verify_tls=False):
    """Read-only device identity through the vendored adapter (login + 'show system info' style reads; no config change)."""
    a = adapters.get(kind)(host, port, creds or {}, {}, verify_tls, log=lambda *a, **k: None)
    ident = a.preflight()
    mode, src = fips_guidance.crypto_mode(ident, {})
    return {"hostname": ident.get("hostname", ""), "model": ident.get("model", ""), "version": ident.get("version", ""),
            "crypto_mode": mode, "crypto_mode_source": src, "fips_cc": fips_guidance.is_fips_mode(mode)}


def stage_key(level_id, cn, sans=()):
    """New private key + CSR for a level (classical levels only need the bundled cryptography)."""
    k = acrcerts.new_key(level_id)
    csr = acrcerts.make_csr(k, cn, list(sans) or [cn], level=level_id)
    return acrcerts.key_pem(k), csr


def plan_steps(kind, label, level_id, cn):
    lv = levels.get(level_id)
    return [f"Change approval (CAB) before anything touches {label}",
            f"Generate a {lv.label} key and CSR for {cn} in MMIT (key stays in MMIT's protected key store)",
            "Sign the CSR with the selected CA profile (ACME / AD CS / internal CA / manual)",
            f"Re-run the encryption-level check against {label}'s live facts (version, FIPS-CC mode)",
            "Import the certificate under a new versioned object name; read it back and compare the fingerprint",
            "Bind it, commit/activate, and confirm the TLS endpoint presents the new leaf",
            "On any failure: rebind the previous certificate and commit (the old object stays until verified)"]


def supported_adapters():
    out = []
    for kind, cls in adapters.kinds_for_ui().items():
        out.append({"kind": kind, "label": cls.cap.label, "status": cls.cap.status, "bindings": list(cls.cap.bindings),
                    "creds": list(cls.cap.creds), "limitations": list(cls.cap.limitations)})
    return out


def guidance(kind):
    return fips_guidance.guidance(kind)
